package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/mem"
)

type rawCodec struct{}

// The upstream sees the standard protobuf content type.
func (rawCodec) Name() string { return "proto" }

func (rawCodec) Marshal(value any) (mem.BufferSlice, error) {
	body, ok := value.([]byte)
	if !ok {
		return nil, errors.New("raw gRPC message must be a byte slice")
	}
	return mem.BufferSlice{mem.SliceBuffer(body)}, nil
}

func (rawCodec) Unmarshal(data mem.BufferSlice, value any) error {
	body, ok := value.(*[]byte)
	if !ok {
		return errors.New("raw gRPC destination must be a byte slice pointer")
	}
	*body = data.Materialize()
	return nil
}

// upstreamCodec sends the plain "application/grpc" content type. Google's
// frontends answer 404 to "application/grpc+proto" (observed 2026-11-29).
type upstreamCodec struct{ rawCodec }

func (upstreamCodec) Name() string { return "" }

type bearerToken string

func (token bearerToken) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer " + string(token)}, nil
}

func (bearerToken) RequireTransportSecurity() bool { return true }

type upstreamPool struct {
	mu          sync.Mutex
	connections map[string]*grpc.ClientConn
	dialOptions []grpc.DialOption // Tests can supply a dialer and trust root.
}

func (p *upstreamPool) connection(upstream string) (*grpc.ClientConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if conn := p.connections[upstream]; conn != nil {
		return conn, nil
	}
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})),
		grpc.WithNoProxy(),
		grpc.WithDisableServiceConfig(),
		grpc.WithDisableRetry(),
		grpc.WithDefaultCallOptions(grpc.ForceCodecV2(upstreamCodec{}), grpc.MaxCallRecvMsgSize(maxResponseBytes)),
	}
	// grpc.NewClient does not dial until the first RPC.
	conn, err := grpc.NewClient("dns:///"+upstream, append(opts, p.dialOptions...)...)
	if err != nil {
		return nil, err
	}
	p.connections[upstream] = conn
	return conn, nil
}

func (p *upstreamPool) close() error {
	var err error
	for _, conn := range p.connections {
		err = errors.Join(err, conn.Close())
	}
	return err
}
