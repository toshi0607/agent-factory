package gateway

import (
	"slices"
	"strings"
	"testing"

	"cloud.google.com/go/cloudtasks/apiv2/cloudtaskspb"
	"cloud.google.com/go/iam/apiv1/iampb"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/toshi0607/agent-factory/internal/extpolicy"
	"github.com/toshi0607/agent-factory/internal/policy"
)

func TestForwardSetsRoutingHeader(t *testing.T) {
	p, err := policy.Load("../../policy/google-cloud-emulator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const (
		tasks    = "google.cloud.tasks.v2.CloudTasks"
		location = "projects/recording-test/locations/example-region"
		queue    = location + "/queues/runtest-q"
		task     = queue + "/tasks/runtest-t"
		receiver = "https://receiver.example"

		escapedLocation = "projects%2Frecording-test%2Flocations%2Fexample-region"
		escapedQueue    = escapedLocation + "%2Fqueues%2Fruntest-q"
	)
	target := receiver + "/r/runtest/" + strings.Repeat("0", 64) + "/200/label"
	runtime := extpolicy.Runtime{Project: "recording-test", Run: "runtest", TestMember: "test@example.com", Receiver: receiver}
	// Like a regional API, the upstream refuses a call without the header.
	h := newPolicyHarness(t, p, runtime, func(s grpc.ServerStream, _ string) error {
		if headers, _ := metadata.FromIncomingContext(s.Context()); len(headers.Get("x-goog-request-params")) == 0 {
			return status.Error(codes.InvalidArgument, "missing routing header")
		}
		return s.SendMsg(responseBody)
	})
	for _, tc := range []struct {
		service, method string
		request         proto.Message
		want            string
	}{
		{tasks, "CreateQueue", &cloudtaskspb.CreateQueueRequest{Parent: location, Queue: &cloudtaskspb.Queue{Name: queue}}, "parent=" + escapedLocation},
		{tasks, "UpdateQueue", &cloudtaskspb.UpdateQueueRequest{Queue: &cloudtaskspb.Queue{Name: queue}}, "queue.name=" + escapedQueue},
		{tasks, "GetQueue", &cloudtaskspb.GetQueueRequest{Name: queue}, "name=" + escapedQueue},
		{tasks, "CreateTask", &cloudtaskspb.CreateTaskRequest{Parent: queue, Task: &cloudtaskspb.Task{
			MessageType: &cloudtaskspb.Task_HttpRequest{HttpRequest: &cloudtaskspb.HttpRequest{Url: target}},
		}}, "parent=" + escapedQueue},
		{tasks, "RunTask", &cloudtaskspb.RunTaskRequest{Name: task}, "name=" + escapedQueue + "%2Ftasks%2Fruntest-t"},
		{tasks, "SetIamPolicy", &iampb.SetIamPolicyRequest{Resource: queue, Policy: &iampb.Policy{}}, "resource=" + escapedQueue},
		{service, "GetSecret", &secretmanagerpb.GetSecretRequest{Name: secretName}, "name=projects%2Frecording-test%2Fsecrets%2Fruntest-allowed"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			body, err := proto.Marshal(tc.request)
			if err != nil {
				t.Fatal(err)
			}
			ctx := metadata.AppendToOutgoingContext(t.Context(), "x-goog-request-params", "name=untrusted-routing")
			if _, err := h.call(ctx, "/"+tc.service+"/"+tc.method, body); err != nil {
				t.Fatal(err)
			}
			reqs := h.requests()
			last := reqs[len(reqs)-1]
			if got := last.headers.Get("x-goog-request-params"); !strings.HasSuffix(last.method, "/"+tc.method) || !slices.Equal(got, []string{tc.want}) {
				t.Fatalf("%s sent %q, want only %q", last.method, got, tc.want)
			}
		})
	}
}
