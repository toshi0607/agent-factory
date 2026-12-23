// Package receiver is the replay counterpart of the delivery receiver Worker in
// receiver/, and turns the logs of both into AwaitDeliveries responses.
package receiver

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/toshi0607/agent-factory/internal/harness"
)

// These limits and patterns follow receiver/src/rules.ts and index.ts.
const (
	maxRecords        = 50
	maxBodyBytes      = 8 << 10
	maxHeaderBytes    = 256
	maxHeaderNameSize = 64
	maxHeaders        = 32
	maxMethodBytes    = 16
)

var (
	runPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	hashPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	scriptPattern = regexp.MustCompile(`^` + harness.ScriptPattern + `$`)
	labelPattern  = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
)

// Record is one logged arrival. Attempt counts from zero for each script and label.
type Record struct {
	Seq           int               `json:"seq"`
	Label         string            `json:"label"`
	Script        string            `json:"script"`
	Method        string            `json:"method"`
	Headers       map[string]string `json:"headers"`
	Body          []byte            `json:"body_base64"`
	BodyTruncated bool              `json:"body_truncated"`
	Attempt       int               `json:"attempt"`
	ReceivedAtMS  int64             `json:"received_at_ms"`
}

type route struct{ run, hash, script, label string }

// parsePath matches the raw path, so percent-encoded forms are never accepted.
func parsePath(path string) (route, bool) {
	parts := strings.Split(path, "/")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "r" {
		return route{}, false
	}
	r := route{parts[2], parts[3], parts[4], parts[5]}
	return r, runPattern.MatchString(r.run) && hashPattern.MatchString(r.hash) &&
		scriptPattern.MatchString(r.script) && labelPattern.MatchString(r.label)
}

func statusFor(script string, attempt int) int {
	statuses := strings.Split(script, ".")
	status, _ := strconv.Atoi(statuses[min(attempt, len(statuses)-1)])
	return status
}

// Receiver answers the deliveries of one replayed scenario and logs them.
type Receiver struct {
	address string // Expansion of ${RECEIVER}.
	host    string

	mu      sync.Mutex
	records []Record
}

// New returns a receiver for base and run with an empty log.
func New(base, run string) *Receiver {
	return &Receiver{
		address: harness.ReceiverAddress(base, run, harness.KeyHash("")),
		host:    strings.TrimPrefix(base, "https://"),
	}
}

// Address is the expansion of ${RECEIVER}.
func (r *Receiver) Address() string { return r.address }

// Records returns the arrivals so far.
func (r *Receiver) Records() []Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.records)
}

// ServeHTTP answers every request with an empty body. A request for another
// host or address would not have reached this log, so it gets 404 and no record.
func (r *Receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	path, _, _ := strings.Cut(req.RequestURI, "?")
	route, ok := parsePath(path)
	if !ok || !strings.EqualFold(req.Host, r.host) || !strings.HasPrefix(path, strings.TrimPrefix(r.address, "https://"+r.host)+"/") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBodyBytes+1))
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	attempt := r.record(Record{
		Label: route.label, Script: route.script, Method: req.Method[:min(len(req.Method), maxMethodBytes)],
		Headers: keepHeaders(req.Header), Body: body[:min(len(body), maxBodyBytes)], BodyTruncated: len(body) > maxBodyBytes,
	})
	w.WriteHeader(statusFor(route.script, attempt))
}

// record stores the arrival if there is room and returns its attempt index.
func (r *Receiver) record(arrival Record) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, earlier := range r.records {
		if earlier.Script == arrival.Script && earlier.Label == arrival.Label {
			arrival.Attempt++
		}
	}
	if len(r.records) < maxRecords {
		arrival.Seq = len(r.records) + 1
		r.records = append(r.records, arrival)
	}
	return arrival.Attempt
}

func keepHeaders(headers http.Header) map[string]string {
	all := make(map[string]string, len(headers))
	for name, values := range headers {
		all[strings.ToLower(name)] = strings.Join(values, ", ")
	}
	kept := make(map[string]string)
	for _, name := range slices.Sorted(maps.Keys(all)) {
		if len(name) > maxHeaderNameSize || len(kept) >= maxHeaders {
			continue
		}
		if strings.HasPrefix(name, "x-cloudtasks-") || name == "content-type" || name == "user-agent" {
			kept[name] = all[name][:min(len(all[name]), maxHeaderBytes)]
		}
	}
	return kept
}

// ParseLog decodes a read-back response. The error never quotes the log.
func ParseLog(data []byte) ([]Record, error) {
	var log struct {
		Records *[]Record `json:"records"`
	}
	if json.Unmarshal(data, &log) != nil || log.Records == nil || len(*log.Records) > maxRecords {
		return nil, errors.New("invalid receiver log")
	}
	return *log.Records, nil
}

// Deliveries builds the AwaitDeliveries response. Order of arrival depends on
// timing, so the result is sorted by label and attempt. The value of
// x-cloudtasks-tasketa is a time and is left out; its name stays in names.
func Deliveries(records []Record, run string) *dynamicpb.Message {
	sorted := slices.Clone(records)
	slices.SortFunc(sorted, func(a, b Record) int {
		return cmp.Or(cmp.Compare(a.Label, b.Label), cmp.Compare(a.Attempt, b.Attempt), cmp.Compare(a.Script, b.Script), cmp.Compare(a.Seq, b.Seq))
	})
	response := harness.NewMessage("AwaitDeliveriesResponse")
	deliveries := response.Mutable(response.Descriptor().Fields().ByName("deliveries")).List()
	for _, record := range sorted {
		headers := harness.NewMessage("DeliveryHeaders")
		names := headers.Mutable(headers.Descriptor().Fields().ByName("names")).List()
		for _, name := range slices.Sorted(maps.Keys(record.Headers)) {
			names.Append(protoreflect.ValueOfString(name))
		}
		value := func(name string) string { return strings.ToValidUTF8(record.Headers[name], "\uFFFD") }
		harness.Set(headers, "content_type", value("content-type"))
		harness.Set(headers, "user_agent", value("user-agent"))
		harness.Set(headers, "queue_name", value("x-cloudtasks-queuename"))
		harness.Set(headers, "task_retry_count", value("x-cloudtasks-taskretrycount"))
		harness.Set(headers, "task_execution_count", value("x-cloudtasks-taskexecutioncount"))
		task := value("x-cloudtasks-taskname")
		if strings.HasPrefix(task, run+"-") {
			harness.Set(headers, "task_name", task)
		} else {
			harness.Set(headers, "generated_task_name", task)
		}
		delivery := harness.NewMessage("Delivery")
		harness.Set(delivery, "label", record.Label)
		harness.Set(delivery, "attempt", int32(record.Attempt))
		harness.Set(delivery, "method", record.Method)
		harness.Set(delivery, "body", record.Body)
		harness.Set(delivery, "headers", headers.ProtoReflect())
		deliveries.Append(protoreflect.ValueOfMessage(delivery))
	}
	return response
}
