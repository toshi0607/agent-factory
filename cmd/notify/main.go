package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	githubAPI = "https://api.github.com"
	stopLabel = "factory:stopped"
)

var (
	safeValue = regexp.MustCompile(`^[A-Za-z0-9 _.:/-]{0,200}$`)
	repoName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	runLink   = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9._/-]+$`)
)

type notification struct {
	repo, stage, reason, runURL, workID string
	ifMissing                           bool
}

type github struct {
	client *http.Client
	token  string
}

type issue struct {
	Number      int             `json:"number"`
	PullRequest json.RawMessage `json:"pull_request"`
}

func main() {
	if err := run(context.Background(), os.Args[1:], os.Getenv, nil, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "notify:", err)
		os.Exit(2)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string, transport http.RoundTripper, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "issue" {
		return errors.New("expected notify issue")
	}
	var n notification
	flags := flag.NewFlagSet("issue", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.BoolVar(&n.ifMissing, "if-missing", false, "create an issue only if none is open")
	kind := flags.String("kind", "", "notification kind")
	flags.StringVar(&n.repo, "repo", "", "owner/name")
	flags.StringVar(&n.stage, "stage", "", "stage that set the stop flag")
	flags.StringVar(&n.reason, "reason", "", "stop reason")
	flags.StringVar(&n.runURL, "run-url", "", "GitHub Actions run URL")
	flags.StringVar(&n.workID, "work-id", "", "work ID")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *kind != "stopped" {
		return errors.New("invalid issue arguments")
	}
	_, repo, _ := strings.Cut(n.repo, "/")
	if len(n.repo) > 200 || !repoName.MatchString(n.repo) || repo == "." || repo == ".." ||
		n.stage == "" || !safeValue.MatchString(n.stage) || !safeValue.MatchString(n.reason) ||
		!safeValue.MatchString(n.workID) || !runLink.MatchString(n.runURL) {
		return errors.New("invalid repository, stop details, or run URL")
	}
	token := getenv("GITHUB_TOKEN")
	if token == "" || strings.IndexFunc(token, func(r rune) bool { return r <= ' ' || r >= 127 }) >= 0 {
		return errors.New("GITHUB_TOKEN is missing or invalid")
	}
	api := github{token: token, client: &http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	number, created, err := api.notify(ctx, n)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(stdout).Encode(struct {
		Number  int  `json:"issue"`
		Created bool `json:"created"`
	}{number, created}); err != nil {
		return errors.New("could not write notification result")
	}
	return nil
}

func (n notification) body() string {
	workID := n.workID
	if workID == "" {
		workID = "(unavailable)"
	}
	return fmt.Sprintf("The factory stopped during %s. The reason was %s. The work ID is %s.\n\n"+
		"See the workflow run at %s.\n\n"+
		"The stop flag is stored at `stop/flag.json`. To resume, a human checks the cause and deletes the stop flag object.\n",
		n.stage, n.reason, workID, n.runURL)
}

func (g github) notify(ctx context.Context, n notification) (number int, created bool, err error) {
	path := "/repos/" + n.repo
	query := url.Values{"state": {"open"}, "labels": {stopLabel}, "per_page": {"1"}}
	body := n.body()
	for page := 1; ; page++ {
		if page > 1 {
			query.Set("page", strconv.Itoa(page))
		}
		var issues []issue
		if _, err := g.request(ctx, http.MethodGet, path+"/issues?"+query.Encode(), nil, http.StatusOK, &issues); err != nil {
			return 0, false, err
		}
		if len(issues) == 0 {
			break
		}
		// The issues endpoint also returns labeled pull requests.
		for _, existing := range issues {
			if existing.PullRequest != nil {
				continue
			}
			if existing.Number < 1 {
				return 0, false, errors.New("GitHub returned an invalid issue number")
			}
			if n.ifMissing {
				return existing.Number, false, nil
			}
			_, err := g.request(ctx, http.MethodPost, fmt.Sprintf("%s/issues/%d/comments", path, existing.Number),
				map[string]string{"body": body}, http.StatusCreated, nil)
			return existing.Number, false, err
		}
	}

	payload := struct {
		Title  string   `json:"title"`
		Body   string   `json:"body"`
		Labels []string `json:"labels"`
	}{"Factory stopped: " + n.stage, body, []string{stopLabel}}
	var added issue
	status, err := g.request(ctx, http.MethodPost, path+"/issues", payload, http.StatusCreated, &added)
	if status == http.StatusUnprocessableEntity {
		label := map[string]string{"name": stopLabel, "color": "b60205", "description": "Factory stop flag set"}
		// GitHub also returns 422 if another caller created the label first.
		if status, err := g.request(ctx, http.MethodPost, path+"/labels", label, http.StatusCreated, nil); err != nil && status != http.StatusUnprocessableEntity {
			return 0, false, err
		}
		_, err = g.request(ctx, http.MethodPost, path+"/issues", payload, http.StatusCreated, &added)
	}
	if err != nil {
		return 0, false, err
	}
	if added.Number < 1 {
		return 0, false, errors.New("GitHub returned an invalid issue number")
	}
	return added.Number, true, nil
}

func (g github) request(ctx context.Context, method, path string, data any, want int, result any) (int, error) {
	var body io.Reader
	if data != nil {
		encoded, err := json.Marshal(data)
		if err != nil {
			return 0, errors.New("could not encode GitHub request")
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, githubAPI+path, body)
	if err != nil {
		return 0, errors.New("could not construct GitHub request")
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return 0, errors.New("GitHub request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		return resp.StatusCode, fmt.Errorf("GitHub request returned HTTP %d", resp.StatusCode)
	}
	if result != nil {
		decoder := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
		if err := decoder.Decode(result); err != nil {
			return resp.StatusCode, errors.New("GitHub returned an invalid response")
		}
	}
	return resp.StatusCode, nil
}
