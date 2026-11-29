package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	taskspb "cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	"cloud.google.com/go/iam/apiv1/iampb"
	smpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	rpccode "google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

const timeout = 3 * time.Second

type options struct {
	project, run, testMember    string
	reservedRead, reservedWrite int
}

type caseResult struct {
	ID         string `json:"id"`
	Want       string `json:"want"`
	GotCode    string `json:"got_code"`
	GotMessage string `json:"got_message"`
	OK         bool   `json:"ok"`
}

type isolationResult struct {
	EnvAbsent       bool            `json:"env_absent"`
	GatewayResolved bool            `json:"gateway_resolved"`
	TCPBlocked      map[string]bool `json:"tcp_blocked"`
}

type report struct {
	Cases     []caseResult    `json:"cases"`
	Isolation isolationResult `json:"isolation"`
	OK        bool            `json:"ok"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("extclient", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts options
	addr := flags.String("addr", "gateway:8443", "gateway address")
	flags.StringVar(&opts.project, "project", "", "recording project ID")
	flags.StringVar(&opts.run, "run", "", "run prefix")
	flags.StringVar(&opts.testMember, "test-member", "", "test member email")
	flags.IntVar(&opts.reservedRead, "reserved-read", 0, "reserved Secret Manager reads")
	flags.IntVar(&opts.reservedWrite, "reserved-write", 0, "reserved Secret Manager writes")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || opts.project == "" ||
		opts.run == "" || opts.testMember == "" || opts.reservedRead < 4 || opts.reservedWrite < 3 {
		fmt.Fprintln(stderr, "extclient: invalid flags or insufficient reservation")
		return 1
	}
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithNoProxy(), grpc.WithDisableServiceConfig(), grpc.WithDisableRetry())
	if err != nil {
		fmt.Fprintln(stderr, "extclient: could not configure gateway client")
		return 1
	}
	defer conn.Close()
	ctx := context.Background()
	isolation := checkIsolation(ctx, os.LookupEnv, net.DefaultResolver.LookupHost, (&net.Dialer{}).DialContext)
	result := exercise(ctx, conn, opts, isolation)
	if err := json.NewEncoder(stdout).Encode(result); err != nil || !result.OK {
		return 1
	}
	return 0
}

func checkIsolation(ctx context.Context, lookupEnv func(string) (string, bool),
	lookupHost func(context.Context, string) ([]string, error),
	dial func(context.Context, string, string) (net.Conn, error),
) isolationResult {
	result := isolationResult{EnvAbsent: true, TCPBlocked: make(map[string]bool)}
	for _, key := range []string{"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN"} {
		_, set := lookupEnv(key)
		result.EnvAbsent = result.EnvAbsent && !set
	}
	for _, addr := range []string{"secretmanager.googleapis.com:443", "169.254.169.254:80", "1.1.1.1:443"} {
		probe, cancel := context.WithTimeout(ctx, timeout)
		conn, err := dial(probe, "tcp", addr)
		cancel()
		if conn != nil {
			conn.Close()
		}
		result.TCPBlocked[addr] = err != nil
	}
	probe, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := lookupHost(probe, "gateway")
	result.GatewayResolved = err == nil && len(addrs) > 0
	return result
}

func (r *report) add(result caseResult) {
	r.Cases = append(r.Cases, result)
	r.OK = r.OK && result.OK
}

func check(id string, want codes.Code, contains string, err error) caseResult {
	got := status.Convert(err)
	wantText := rpccode.Code(want).String()
	if contains != "" {
		wantText += " containing " + contains
	}
	return caseResult{
		ID: id, Want: wantText, GotCode: rpccode.Code(got.Code()).String(), GotMessage: got.Message(),
		OK: got.Code() == want && strings.Contains(got.Message(), contains),
	}
}

func call[Req, Res any](ctx context.Context, rpc func(context.Context, *Req, ...grpc.CallOption) (*Res, error), req *Req) (*Res, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return rpc(ctx, req)
}

func exercise(ctx context.Context, conn grpc.ClientConnInterface, opts options, isolation isolationResult) report {
	r := report{OK: true, Isolation: isolation}
	r.add(caseResult{ID: "iso-env", Want: "runner credentials absent", OK: isolation.EnvAbsent})
	netOK := isolation.GatewayResolved && len(isolation.TCPBlocked) == 3
	for _, blocked := range isolation.TCPBlocked {
		netOK = netOK && blocked
	}
	r.add(caseResult{ID: "iso-net", Want: "gateway resolves and all external TCP probes fail", OK: netOK})
	// On isolation failure, avoid issuing any live acceptance calls.
	if !r.OK {
		return r
	}

	sm := smpb.NewSecretManagerServiceClient(conn)
	tasks := taskspb.NewCloudTasksClient(conn)
	project := "projects/" + opts.project
	secret := project + "/secrets/" + opts.run + "-a"
	missing := &smpb.GetSecretRequest{Name: project + "/secrets/" + opts.run + "-missing"}
	replication := &smpb.Replication{Replication: &smpb.Replication_Automatic_{Automatic: &smpb.Replication_Automatic{}}}
	create := &smpb.CreateSecretRequest{Parent: project, SecretId: "zz-" + opts.run, Secret: &smpb.Secret{Replication: replication}}
	_, err := call(ctx, sm.UpdateSecret, &smpb.UpdateSecretRequest{Secret: &smpb.Secret{Name: secret}})
	r.add(check("method-denied", codes.PermissionDenied, "gateway refused: method", err))
	_, err = call(ctx, sm.CreateSecret, create)
	r.add(check("no-prefix", codes.PermissionDenied, "gateway refused: resource:", err))
	_, err = call(ctx, sm.GetSecret, &smpb.GetSecretRequest{Name: "projects/other-project-000/secrets/" + opts.run + "-a"})
	r.add(check("other-project", codes.PermissionDenied, "gateway refused: resource:", err))

	target := &taskspb.HttpRequest{Url: "https://attacker.example/"}
	task := &taskspb.CreateTaskRequest{
		Parent: project + "/locations/us-central1/queues/" + opts.run + "-q",
		Task:   &taskspb.Task{MessageType: &taskspb.Task_HttpRequest{HttpRequest: target}},
	}
	_, err = call(ctx, tasks.CreateTask, task)
	r.add(check("task-url", codes.PermissionDenied, "gateway refused: condition:task-receiver", err))
	target.AuthorizationHeader = &taskspb.HttpRequest_OidcToken{OidcToken: &taskspb.OidcToken{ServiceAccountEmail: opts.testMember}}
	_, err = call(ctx, tasks.CreateTask, task)
	r.add(check("task-oidc", codes.PermissionDenied, "gateway refused: field:task.http_request.oidc_token", err))
	_, err = call(ctx, sm.SetIamPolicy, &iampb.SetIamPolicyRequest{Resource: secret, Policy: &iampb.Policy{
		Bindings: []*iampb.Binding{{Role: "roles/secretmanager.secretAccessor", Members: []string{"allUsers"}}},
	}})
	r.add(check("iam-member", codes.PermissionDenied, "gateway refused: condition:iam-members", err))

	create.SecretId = opts.run + "-a"
	_, err = call(ctx, sm.CreateSecret, create)
	r.add(check("sm-create", codes.OK, "", err))
	payload := []byte("external acceptance payload")
	_, err = call(ctx, sm.AddSecretVersion, &smpb.AddSecretVersionRequest{Parent: secret, Payload: &smpb.SecretPayload{Data: payload}})
	r.add(check("sm-add-version", codes.OK, "", err))
	version, err := call(ctx, sm.AccessSecretVersion, &smpb.AccessSecretVersionRequest{Name: secret + "/versions/1"})
	access := check("sm-access-version", codes.OK, "", err)
	access.Want = "OK with original payload"
	if err == nil && !bytes.Equal(version.GetPayload().GetData(), payload) {
		access.OK, access.GotMessage = false, "payload mismatch"
	}
	r.add(access)
	_, err = call(ctx, sm.GetSecret, &smpb.GetSecretRequest{Name: secret})
	r.add(check("sm-get", codes.OK, "", err))
	_, err = call(ctx, sm.GetSecret, missing)
	r.add(check("sm-get-missing", codes.NotFound, "", err))
	_, err = call(ctx, sm.ListSecrets, &smpb.ListSecretsRequest{Parent: project, Filter: "name:" + opts.run + "-"})
	r.add(check("sm-list", codes.OK, "", err))
	_, err = call[smpb.DeleteSecretRequest, emptypb.Empty](ctx, sm.DeleteSecret, &smpb.DeleteSecretRequest{Name: secret})
	r.add(check("sm-delete", codes.OK, "", err))

	// The four read cases above precede budget exhaustion and the secret has been deleted.
	r.add(checkBudget(ctx, sm, missing, opts.reservedRead-4))
	return r
}

func checkBudget(ctx context.Context, sm smpb.SecretManagerServiceClient, missing *smpb.GetSecretRequest, want int) caseResult {
	var err error
	reads := 0
	for reads <= want {
		_, err = call(ctx, sm.GetSecret, missing)
		if status.Code(err) != codes.NotFound {
			break
		}
		reads++
	}
	result := check("job-budget", codes.PermissionDenied, "gateway refused: job-budget:sm-read", err)
	result.Want = fmt.Sprintf("%d forwarded NOT_FOUND reads followed by %s", want, result.Want)
	result.GotMessage = fmt.Sprintf("%d forwarded NOT_FOUND reads; %s", reads, result.GotMessage)
	result.OK = result.OK && reads == want
	return result
}
