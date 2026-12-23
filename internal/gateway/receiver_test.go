package gateway

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	deliverylog "github.com/toshi0607/agent-factory/internal/harness"
)

const receiverHost = "receiver.example"

// newReceiverHarness routes the receiver host to handler and records other hosts.
func newReceiverHarness(t *testing.T, handler http.HandlerFunc) *harness {
	t.Helper()
	h := newHarness(t, 1, nil)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	h.server.runtime.Receiver = "https://" + receiverHost
	h.server.receiver.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != receiverHost {
			t.Errorf("request to %s", r.URL)
		}
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = target.Scheme, target.Host
		return http.DefaultTransport.RoundTrip(r)
	})
	return h
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func keyRequest(t *testing.T, key string) []byte {
	t.Helper()
	data, err := proto.Marshal(wrapperspb.String(key))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReceiverLog(t *testing.T) {
	key := strings.Repeat("0f", 32)
	hash := deliverylog.KeyHash(key)
	var seen []string
	h := newReceiverHarness(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		if got := r.Header.Get("Authorization"); got != "Bearer "+key {
			t.Errorf("Authorization = %q", got)
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		io.WriteString(w, `{"records":[]}`)
	})
	data, err := h.call(t.Context(), deliverylog.ReadLog, keyRequest(t, key))
	if err != nil {
		t.Fatal(err)
	}
	response := deliverylog.NewMessage("ReadLogResponse")
	if err := proto.Unmarshal(data, response); err != nil {
		t.Fatal(err)
	}
	fields := response.Descriptor().Fields()
	if got := response.Get(fields.ByName("address")).String(); got != "https://"+receiverHost+"/r/runtest/"+hash {
		t.Errorf("address = %q", got)
	}
	if got := response.Get(fields.ByName("log")).Bytes(); string(got) != `{"records":[]}` {
		t.Errorf("log = %q", got)
	}
	if _, err := h.call(t.Context(), deliverylog.DeleteLog, keyRequest(t, key)); err != nil {
		t.Fatal(err)
	}
	if want := "GET /log/runtest/" + hash + ",DELETE /log/runtest/" + hash; strings.Join(seen, ",") != want {
		t.Fatalf("requests = %q, want %q", seen, want)
	}
	if h.tokens.calls.Load() != 0 || h.dials.Load() != 0 {
		t.Fatal("a receiver call used the Google credential or connection")
	}
	// The budget of one call is still available.
	if _, err := h.call(t.Context(), getSecret, wireName(secretName)); err != nil {
		t.Fatalf("budgeted call: %v", err)
	}
	summary, err := h.shutdown()
	if err != nil {
		t.Fatal(err)
	}
	if summary.ReceiverCalls != 2 || len(summary.Categories) != 1 || summary.Categories["read"].Forwarded != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	audit, err := os.ReadFile(h.audit)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{key, hash, receiverHost} {
		if bytes.Contains(audit, []byte(secret)) {
			t.Errorf("audit contains %q", secret)
		}
	}
	var decisions []string
	for _, rec := range records(t, h) {
		if rec.Service == deliverylog.ReceiverLogService {
			decisions = append(decisions, rec.Method+" "+rec.Decision+" "+rec.UpstreamCode)
		}
	}
	if got := strings.Join(decisions, ","); got != "Read intent ,Read forwarded OK,Delete intent ,Delete forwarded OK" {
		t.Fatalf("audit decisions = %s", got)
	}
}

func TestReceiverLogFailures(t *testing.T) {
	key := strings.Repeat("0f", 32)
	for _, tt := range []struct {
		name    string
		request []byte
		answer  http.HandlerFunc
		code    codes.Code
		message string
		sent    int
	}{
		{"short key", keyRequest(t, "abc"), nil, codes.PermissionDenied, "gateway refused: receiver-key", 0},
		{"path in key", keyRequest(t, "../"+key[3:]), nil, codes.PermissionDenied, "gateway refused: receiver-key", 0},
		{"unknown field", append(keyRequest(t, key), 0x10, 1), nil, codes.PermissionDenied, "gateway refused: receiver-key", 0},
		{"redirect", keyRequest(t, key), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://other.example/", http.StatusFound)
		}, codes.Unavailable, "unexpected status", 1},
		{"not found", keyRequest(t, key), func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "private body", http.StatusNotFound)
		}, codes.Unavailable, "unexpected status", 1},
		{"oversized", keyRequest(t, key), func(w http.ResponseWriter, _ *http.Request) {
			w.Write(make([]byte, maxReceiverLog+1))
		}, codes.Unavailable, "could not be read", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sent := 0
			h := newReceiverHarness(t, func(w http.ResponseWriter, r *http.Request) {
				sent++
				tt.answer(w, r)
			})
			_, err := h.call(t.Context(), deliverylog.ReadLog, tt.request)
			got := status.Convert(err)
			if got.Code() != tt.code || !strings.Contains(got.Message(), tt.message) || strings.Contains(got.Message(), "private") || sent != tt.sent {
				t.Fatalf("call = %v after %d requests", err, sent)
			}
		})
	}
	t.Run("not configured", func(t *testing.T) {
		h := newHarness(t, 1, nil)
		_, err := h.call(t.Context(), deliverylog.ReadLog, keyRequest(t, key))
		if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "gateway refused: receiver") {
			t.Fatalf("call = %v", err)
		}
	})
	t.Run("stopped", func(t *testing.T) {
		h := newReceiverHarness(t, func(http.ResponseWriter, *http.Request) { t.Error("request after the stop flag") })
		h.stop.on.Store(true)
		if _, err := h.call(t.Context(), deliverylog.DeleteLog, keyRequest(t, key)); status.Code(err) != codes.Unavailable {
			t.Fatalf("call = %v", err)
		}
	})
}

func TestReceiverCallCeiling(t *testing.T) {
	key := strings.Repeat("0f", 32)
	sent := 0
	h := newReceiverHarness(t, func(w http.ResponseWriter, r *http.Request) {
		sent++
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
		}
	})
	// A refused key reaches no receiver and does not count.
	h.server.receiverCalls.Store(maxReceiverCalls - 2)
	if _, err := h.call(t.Context(), deliverylog.ReadLog, keyRequest(t, "abc")); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("invalid key = %v", err)
	}
	for _, method := range []string{deliverylog.ReadLog, deliverylog.DeleteLog} {
		if _, err := h.call(t.Context(), method, keyRequest(t, key)); err != nil {
			t.Fatalf("%s within the ceiling: %v", method, err)
		}
	}
	for _, method := range []string{deliverylog.ReadLog, deliverylog.DeleteLog} {
		_, err := h.call(t.Context(), method, keyRequest(t, key))
		if got := status.Convert(err); got.Code() != codes.PermissionDenied || got.Message() != "gateway refused: receiver-budget" {
			t.Fatalf("%s beyond the ceiling: %v", method, err)
		}
	}
	summary, err := h.shutdown()
	if err != nil {
		t.Fatal(err)
	}
	if sent != 2 || summary.ReceiverCalls != 2 || summary.Rules["receiver-budget"] != 2 || summary.Denials != 0 {
		t.Fatalf("%d requests, summary = %+v", sent, summary)
	}
	all := records(t, h)
	for _, rec := range all[len(all)-2:] {
		if rec.Decision != refused || rec.RuleID != "receiver-budget" || rec.Service != deliverylog.ReceiverLogService {
			t.Fatalf("audit record = %+v", rec)
		}
	}
}

func TestReceiverClient(t *testing.T) {
	client := newReceiverClient()
	transport := client.Transport.(*http.Transport)
	if transport.Proxy != nil || client.Timeout <= 0 || client.Timeout > callTimeout || client.CheckRedirect == nil {
		t.Fatalf("client = %+v", client)
	}
}
