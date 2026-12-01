package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/stats"
)

type emulatorStarter func(binary string) (*grpc.ClientConn, func() error, error)

const (
	startupLimit  = 5 * time.Second
	shutdownLimit = 5 * time.Second
	listeningLine = "google-cloud-emulator listening on "
)

func startEmulator(binary string) (*grpc.ClientConn, func() error, error) {
	return startProcess(binary, startupLimit, shutdownLimit)
}

func startProcess(binary string, startup, shutdown time.Duration) (*grpc.ClientConn, func() error, error) {
	cmd := exec.Command(binary, "-addr", "127.0.0.1:0")
	output, writer, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	cmd.Stdout = writer
	err = cmd.Start()
	writer.Close()
	if err != nil {
		output.Close()
		return nil, nil, err
	}

	done := make(chan struct{})
	go func() {
		cmd.Wait()
		close(done)
	}()
	stop := func() error {
		defer output.Close()
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return err
		}
		timer := time.NewTimer(shutdown)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return err
			}
			<-done
		}
		return nil
	}

	listening := make(chan string, 1)
	go readListeningAddress(output, listening)
	timer := time.NewTimer(startup)
	defer timer.Stop()
	select {
	case addr, ok := <-listening:
		host, port, err := net.SplitHostPort(addr)
		portNumber, portErr := strconv.ParseUint(port, 10, 16)
		switch {
		case !ok:
			err = errors.New("emulator stdout closed before the listening line")
		case err != nil || host != "127.0.0.1" || portErr != nil || portNumber == 0:
			err = errors.New("emulator listening address must be 127.0.0.1 with a nonzero numeric port")
		default:
			conn, err := newEmulatorClient(addr)
			if err == nil {
				return conn, func() error { return errors.Join(conn.Close(), stop()) }, nil
			}
			return nil, nil, errors.Join(err, stop())
		}
		return nil, nil, errors.Join(err, stop())
	case <-timer.C:
		return nil, nil, errors.Join(errors.New("timed out waiting for emulator listening line"), stop())
	}
}

func readListeningAddress(output io.Reader, listening chan<- string) {
	defer close(listening)
	reader := bufio.NewReader(output)
	for {
		line, err := reader.ReadString('\n')
		if addr, ok := strings.CutPrefix(strings.TrimRight(line, "\r\n"), listeningLine); ok {
			listening <- addr
			io.Copy(io.Discard, reader)
			return
		}
		if err != nil {
			return
		}
	}
}

func newEmulatorClient(addr string, options ...grpc.DialOption) (*grpc.ClientConn, error) {
	defaults := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithNoProxy(),
		grpc.WithDisableServiceConfig(),
		grpc.WithDisableRetry(),
		grpc.WithStatsHandler(statusTracker{}),
	}
	return grpc.NewClient("passthrough:///"+addr, append(defaults, options...)...)
}

type statusKey struct{}

// statusTracker distinguishes a server's gRPC status from a local transport failure.
type statusTracker struct{}

func (statusTracker) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

func (statusTracker) HandleRPC(ctx context.Context, event stats.RPCStats) {
	if _, ok := event.(*stats.InTrailer); ok {
		if received, ok := ctx.Value(statusKey{}).(*atomic.Bool); ok {
			received.Store(true)
		}
	}
}

func (statusTracker) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}

func (statusTracker) HandleConn(context.Context, stats.ConnStats) {}
