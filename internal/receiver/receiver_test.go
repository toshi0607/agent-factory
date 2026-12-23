package receiver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/recording"
)

func TestVectors(t *testing.T) {
	data, err := os.ReadFile("../../receiver/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Valid []struct {
			Path           string `json:"path"`
			ArrivalsBefore int    `json:"arrivals_before"`
			WantStatus     int    `json:"want_status"`
		} `json:"valid"`
		Invalid []string `json:"invalid"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil || len(vectors.Valid) == 0 || len(vectors.Invalid) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range vectors.Valid {
		route, ok := parsePath(v.Path)
		if !ok {
			t.Errorf("rejected %s", v.Path)
			continue
		}
		r := &Receiver{}
		status := 0
		for range v.ArrivalsBefore + 1 {
			status = statusFor(route.script, r.record(Record{Label: route.label, Script: route.script}))
		}
		if status != v.WantStatus {
			t.Errorf("%s after %d arrivals: status %d, want %d", v.Path, v.ArrivalsBefore, status, v.WantStatus)
		}
	}
	for _, path := range vectors.Invalid {
		if _, ok := parsePath(path); ok {
			t.Errorf("accepted %s", path)
		}
	}
}

func send(t *testing.T, r *Receiver, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	// The emulator sends the origin form with the original Host.
	host, path, _ := strings.Cut(strings.TrimPrefix(target, "https://"), "/")
	req := httptest.NewRequest(http.MethodPost, "/"+path, strings.NewReader(body))
	req.Host = host
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestReceiverLimits(t *testing.T) {
	r := New(harness.ExampleReceiverBase, "r0")
	many := map[string]string{"Content-Type": strings.Repeat("c", 300), "Authorization": "secret", "X-Test-A": "a", "X-Cloudtasks-" + strings.Repeat("n", 60): "long name"}
	for i := range 40 {
		many["X-Cloudtasks-H"+string(rune('a'+i/10))+string(rune('0'+i%10))] = "v"
	}
	if w := send(t, r, r.Address()+"/200/a", strings.Repeat("b", maxBodyBytes+1), many); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatalf("answer = %d %q", w.Code, w.Body)
	}
	got := r.Records()[0]
	if len(got.Body) != maxBodyBytes || !got.BodyTruncated || len(got.Headers) != maxHeaders || len(got.Headers["content-type"]) != maxHeaderBytes {
		t.Fatalf("body %d, truncated %t, headers %d", len(got.Body), got.BodyTruncated, len(got.Headers))
	}
	for name := range got.Headers {
		if name != "content-type" && !strings.HasPrefix(name, "x-cloudtasks-h") {
			t.Errorf("kept header %q", name)
		}
	}
	for _, target := range []string{
		"https://other.invalid" + strings.TrimPrefix(r.Address(), harness.ExampleReceiverBase) + "/200/a",
		strings.Replace(r.Address(), "/r/r0/", "/r/r1/", 1) + "/200/a",
		r.Address() + "/200/%61",
		harness.ExampleReceiverBase + "/log/r0/" + harness.KeyHash(""),
	} {
		if w := send(t, r, target, "", nil); w.Code != http.StatusNotFound {
			t.Errorf("%s: status %d", target, w.Code)
		}
	}
	for range maxRecords + 5 {
		send(t, r, r.Address()+"/503.200/b", "", nil)
	}
	if records := r.Records(); len(records) != maxRecords || records[maxRecords-1].Seq != maxRecords {
		t.Fatalf("%d records", len(records))
	}
}

func TestDeliveries(t *testing.T) {
	const log = `{"records":[
{"seq":1,"label":"b","script":"200","method":"POST","headers":{"x-cloudtasks-taskname":"123","x-cloudtasks-tasketa":"1.5","content-type":"text/plain"},"body_base64":"aGk=","body_truncated":false,"attempt":0,"received_at_ms":1},
{"seq":2,"label":"a","script":"500.200","method":"PUT","headers":{"x-cloudtasks-taskname":"runabc-t","x-cloudtasks-queuename":"runabc-q","x-cloudtasks-taskretrycount":"1","x-cloudtasks-taskexecutioncount":"1","user-agent":"Google-Cloud-Tasks"},"body_base64":"","body_truncated":false,"attempt":1,"received_at_ms":3},
{"seq":3,"label":"a","script":"500.200","method":"PUT","headers":{},"body_base64":"","body_truncated":false,"attempt":0,"received_at_ms":2}]}`
	records, err := ParseLog([]byte(log))
	if err != nil {
		t.Fatal(err)
	}
	got, err := recording.MarshalProto(Deliveries(records, "runabc"))
	if err != nil {
		t.Fatal(err)
	}
	want := harness.NewMessage("AwaitDeliveriesResponse")
	if err := protojson.Unmarshal([]byte(`{"deliveries":[
{"label":"a","method":"PUT","headers":{}},
{"label":"a","attempt":1,"method":"PUT","headers":{"names":["user-agent","x-cloudtasks-queuename","x-cloudtasks-taskexecutioncount","x-cloudtasks-taskname","x-cloudtasks-taskretrycount"],
 "userAgent":"Google-Cloud-Tasks","queueName":"runabc-q","taskName":"runabc-t","taskRetryCount":"1","taskExecutionCount":"1"}},
{"label":"b","method":"POST","body":"aGk=","headers":{"names":["content-type","x-cloudtasks-tasketa","x-cloudtasks-taskname"],"contentType":"text/plain","generatedTaskName":"123"}}]}`), want); err != nil {
		t.Fatal(err)
	}
	wantJSON, err := recording.MarshalProto(want)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(wantJSON) {
		t.Fatalf("deliveries = %s\nwant %s", got, wantJSON)
	}
	for _, bad := range []string{"", "{}", `{"records":null}`, `{"records":[{"attempt":"x"}]}`} {
		if _, err := ParseLog([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
