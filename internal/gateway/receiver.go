package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"time"

	rpccode "google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	deliverylog "github.com/toshi0607/agent-factory/internal/harness"
)

const (
	// The rest of a 4 MiB response is left for the address and framing.
	maxReceiverLog  = maxResponseBytes - 4<<10
	receiverTimeout = 10 * time.Second
	// maxReceiverCalls bounds the Read and Delete calls of one gateway run.
	maxReceiverCalls = 2000
)

// newReceiverClient returns a client that shares nothing with the Google
// connections, so no credential can reach the receiver.
func newReceiverClient() *http.Client {
	return &http.Client{
		Timeout: receiverTimeout,
		Transport: &http.Transport{
			Proxy: nil, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: receiverTimeout, IdleConnTimeout: time.Minute, MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// receiverLog reads or deletes one delivery log. The caller supplies only the
// read key: the host comes from the configuration, the run from the gateway's
// runtime and the last segment from the key, so no other URL can be reached.
// The audit names the log by digest and holds neither the key nor its hash.
func (s *Server) receiverLog(ctx context.Context, stream grpc.ServerStream, rec auditRecord, start time.Time, fullMethod string, body []byte) error {
	rec.receiver = true
	var key wrapperspb.StringValue
	if proto.Unmarshal(body, &key) != nil || len(key.ProtoReflect().GetUnknown()) != 0 || !deliverylog.ValidKey(key.Value) {
		return s.refuse(ctx, rec, start, nil, codes.PermissionDenied, "receiver-key")
	}
	if s.runtime.Receiver == "" || s.runtime.Validate() != nil {
		return s.refuse(ctx, rec, start, nil, codes.PermissionDenied, "receiver")
	}
	hash := deliverylog.KeyHash(key.Value)
	path := deliverylog.LogPath(s.runtime.Run, hash)
	httpMethod, want := http.MethodGet, http.StatusOK
	if fullMethod == deliverylog.DeleteLog {
		httpMethod, want = http.MethodDelete, http.StatusNoContent
	}
	request, err := http.NewRequestWithContext(ctx, httpMethod, s.runtime.Receiver+path, nil)
	if err != nil {
		return s.refuse(ctx, rec, start, nil, codes.PermissionDenied, "receiver")
	}
	request.Header.Set("Authorization", "Bearer "+key.Value)
	if s.receiverCalls.Add(1) > maxReceiverCalls {
		return s.refuse(ctx, rec, start, nil, codes.PermissionDenied, "receiver-budget")
	}

	rec.Resources, rec.ResourceSHA256 = []string{"receiver-log/" + s.runtime.Run}, []string{digest([]byte(path))}
	rec.RequestSHA256 = digest(nil)
	rec.Decision = intent
	if err := s.record(&rec, start); err != nil {
		return s.refuse(ctx, rec, start, nil, codes.PermissionDenied, "audit")
	}
	log, err := fetchLog(s.receiver, request, want)
	rec.Decision = forwarded
	code := codes.OK
	if err != nil {
		code = codes.Unavailable
	} else {
		rec.ResponseSHA256, rec.ResponseBytes = digest(log), len(log)
	}
	rec.UpstreamCode = rpccode.Code(code).String()
	if auditErr := s.record(&rec, start); auditErr != nil {
		return refusal(codes.PermissionDenied, "audit")
	}
	if err != nil {
		return status.Error(code, err.Error())
	}
	response := deliverylog.NewMessage("ReadLogResponse")
	if fullMethod == deliverylog.ReadLog {
		deliverylog.Set(response, "address", deliverylog.ReceiverAddress(s.runtime.Receiver, s.runtime.Run, hash))
		deliverylog.Set(response, "log", log)
	}
	data, err := proto.Marshal(response)
	if err != nil {
		return status.Error(codes.Unavailable, "the receiver log could not be encoded")
	}
	return stream.SendMsg(data)
}

// fetchLog returns fixed errors, because an HTTP client error names the URL.
func fetchLog(client *http.Client, request *http.Request, want int) ([]byte, error) {
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("the receiver could not be reached")
	}
	defer response.Body.Close()
	if response.StatusCode != want {
		return nil, errors.New("the receiver answered with an unexpected status")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxReceiverLog+1))
	if err != nil || len(data) > maxReceiverLog {
		return nil, errors.New("the receiver log could not be read")
	}
	return data, nil
}
