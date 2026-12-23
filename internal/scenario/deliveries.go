package scenario

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/recordservice"
)

const (
	maxHarnessWait  = time.Minute
	maxTaskBody     = 8 << 10
	maxTaskHeaders  = 8
	maxHeaderValue  = 256
	maxTaskAttempts = 4
	minTaskBackoff  = time.Second
	maxTaskBackoff  = 4 * time.Second
)

var receiverURL = regexp.MustCompile(`^\$\{RECEIVER\}/(` + harness.ScriptPattern + `)/[a-z0-9-]{1,40}$`)

// UsesReceiver reports whether a run of the scenario needs a delivery receiver.
func (s Scenario) UsesReceiver() bool {
	for _, step := range slices.Concat(s.Steps, s.Cleanup) {
		found := step.RPC == harness.AwaitDeliveries
		walkStrings(step.Request, "", func(_, value string) {
			found = found || strings.Contains(value, harness.ReceiverVariable)
		})
		if found {
			return true
		}
	}
	return false
}

// UsesClock reports whether the step's request depends on the current time.
func (s Step) UsesClock() bool {
	found := false
	walkStrings(s.Request, "", func(_, value string) { found = found || strings.Contains(value, "${NOW+") })
	return found
}

func walkStrings(value any, path string, visit func(path, value string)) {
	switch value := value.(type) {
	case string:
		visit(path, value)
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(value)) {
			walkStrings(value[key], strings.TrimPrefix(path+"."+key, "."), visit)
		}
	case []any:
		for _, entry := range value {
			walkStrings(entry, path+"[]", visit)
		}
	}
}

// checkDeliveries bounds what a scenario can make the service send. It works on
// the request templates, so names compare with their variables in place.
func checkDeliveries(config recordservice.Service, s Scenario, report func(string, string, string)) {
	vars := Variables{Project: "${PROJECT}", Run: "${RUN}", TestMember: "${TEST_MEMBER}", Receiver: harness.ReceiverVariable}
	var (
		wait     time.Duration
		expected int

		// attempts holds the largest max_attempts of each queue with a bounded retry_config.
		attempts  = make(map[string]int)
		unbounded = make(map[string]bool)
		httpQueue = make(map[string]bool)
	)
	type task struct {
		queue    string
		statuses []string
	}
	var tasks []task
	runs := 0
	for _, step := range slices.Concat(s.Steps, s.Cleanup) {
		walkStrings(step.Request, "", func(path, value string) {
			if strings.Contains(value, harness.ReceiverVariable) && path != "task.http_request.url" && path != "task.httpRequest.url" {
				report(step.ID, "receiver", "${RECEIVER} is allowed only in task.http_request.url")
			}
			if strings.Contains(value, "${NOW+") && path != "task.schedule_time" && path != "task.scheduleTime" {
				report(step.ID, "clock", "${NOW+<duration>} is allowed only in task.schedule_time")
			}
		})
		if step.method == nil || step.Request == nil || step.invalidTemplate {
			continue
		}
		request, err := step.request(vars, nil, true)
		if harness.IsStep(step.RPC) {
			if err == nil && len(step.refs) != 0 {
				err = errors.New("response references are not allowed")
			}
			if err == nil {
				err = harness.CheckRequest(step.RPC, request)
			}
			if err != nil {
				report(step.ID, "harness", err.Error())
				continue
			}
			for _, field := range []protoreflect.Name{"duration", "max_wait"} {
				d, _ := harness.Duration(request, field)
				wait += d
			}
			continue
		}
		if err != nil {
			continue // The policy check reports the request.
		}
		message := request.ProtoReflect()
		switch {
		case config.Creates(step.RPC):
			name := stringField(message, "queue", "name")
			limit, bounded := retryLimit(message)
			switch {
			case len(step.refs) == 0 && bounded:
				if step.RPC == config.RPC(config.Create) || attempts[name] != 0 {
					attempts[name] = max(attempts[name], limit)
				}
			case len(step.refs) == 0 && step.RPC == config.RPC(config.Upsert) && keepsRetryConfig(message):
			default:
				unbounded[name] = true
			}
		case step.RPC == config.RPC("RunTask"):
			runs++
		case step.RPC == config.RPC("CreateTask"):
			http, ok := messageField(message, "task", "http_request")
			if !ok {
				continue
			}
			url := stringField(http, "url")
			match := receiverURL.FindStringSubmatch(url)
			if match == nil || len(step.refs) != 0 {
				report(step.ID, "receiver", "task.http_request.url must be ${RECEIVER}/<script>/<label> with 1 to 10 statuses from 200, 404, 429, 500 and 503, and the step must not use response references")
				continue
			}
			if len(http.Get(http.Descriptor().Fields().ByName("body")).Bytes()) > maxTaskBody {
				report(step.ID, "task-body", "task.http_request.body is limited to 8 KiB")
			}
			headers := http.Get(http.Descriptor().Fields().ByName("headers")).Map()
			fits := headers.Len() <= maxTaskHeaders
			headers.Range(func(_ protoreflect.MapKey, value protoreflect.Value) bool {
				fits = fits && len(value.String()) <= maxHeaderValue
				return fits
			})
			if !fits {
				report(step.ID, "task-headers", "task.http_request.headers is limited to 8 headers with values of up to 256 bytes")
			}
			queue := stringField(message, "parent")
			if attempts[queue] == 0 && !unbounded[queue] {
				report(step.ID, "delivery-queue", "the queue of an HTTP task must be created earlier in the scenario")
			}
			httpQueue[queue] = true
			tasks = append(tasks, task{queue, strings.Split(match[1], ".")})
		}
	}
	for queue := range httpQueue {
		if unbounded[queue] {
			report("", "delivery-queue", fmt.Sprintf("every create or update of %q must set retry_config with literal max_attempts 1-4, min_backoff of at least 1s and max_backoff of at most 4s", queue))
		}
	}
	for _, task := range tasks {
		// The script's last status repeats, so a script without 200 uses every attempt.
		limit := attempts[task.queue] // Zero was already reported.
		if success := slices.Index(task.statuses, "200"); success >= 0 {
			limit = min(limit, success+1)
		}
		expected += limit
	}
	if expected += runs; len(tasks) > 0 && expected > harness.MaxDeliveries {
		report("", "deliveries", "the scenario can cause "+strconv.Itoa(expected)+" deliveries, at most 20 are allowed")
	}
	if wait > maxHarnessWait {
		report("", "harness-wait", fmt.Sprintf("harness steps can wait %s in total, at most %s is allowed", wait, maxHarnessWait))
	}
}

func messageField(message protoreflect.Message, path ...protoreflect.Name) (protoreflect.Message, bool) {
	for _, name := range path {
		field := message.Descriptor().Fields().ByName(name)
		if field == nil || !message.Has(field) {
			return nil, false
		}
		message = message.Get(field).Message()
	}
	return message, true
}

func stringField(message protoreflect.Message, path ...protoreflect.Name) string {
	message, ok := messageField(message, path[:len(path)-1]...)
	if !ok {
		return ""
	}
	return message.Get(message.Descriptor().Fields().ByName(path[len(path)-1])).String()
}

// retryLimit returns the queue's max_attempts and whether retry_config bounds
// its deliveries.
func retryLimit(request protoreflect.Message) (int, bool) {
	retry, ok := messageField(request, "queue", "retry_config")
	if !ok {
		return 0, false
	}
	limit := int(retry.Get(retry.Descriptor().Fields().ByName("max_attempts")).Int())
	least, okLeast := harness.Duration(retry.Interface(), "min_backoff")
	most, okMost := harness.Duration(retry.Interface(), "max_backoff")
	return limit, limit >= 1 && limit <= maxTaskAttempts && okLeast && least >= minTaskBackoff && okMost && most <= maxTaskBackoff
}

// keepsRetryConfig reports whether an update's mask leaves retry_config alone.
func keepsRetryConfig(request protoreflect.Message) bool {
	mask, ok := messageField(request, "update_mask")
	if !ok {
		return false
	}
	paths := mask.Get(mask.Descriptor().Fields().ByName("paths")).List()
	for i := range paths.Len() {
		if root, _, _ := strings.Cut(paths.Get(i).String(), "."); root == "retry_config" || root == "*" {
			return false
		}
	}
	return paths.Len() > 0
}
