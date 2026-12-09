package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/stats"
)

type emulatorStarter func(binary string, args ...string) (*grpc.ClientConn, func() error, error)

const (
	startupLimit  = 5 * time.Second
	shutdownLimit = 5 * time.Second
	listeningLine = "google-cloud-emulator listening on "
)

func startEmulator(binary string, args ...string) (*grpc.ClientConn, func() error, error) {
	return startProcess(binary, startupLimit, shutdownLimit, args...)
}

// startProcess runs the emulator with only PATH and a private HOME and TMPDIR
// in its own process group, so stop can end any processes it starts.
func startProcess(binary string, startup, shutdown time.Duration, args ...string) (*grpc.ClientConn, func() error, error) {
	home, err := os.MkdirTemp("", "replay-emulator-")
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(binary, append([]string{"-addr", "127.0.0.1:0"}, args...)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	output, writer, err := os.Pipe()
	if err != nil {
		os.RemoveAll(home)
		return nil, nil, err
	}
	cmd.Stdout = writer
	err = cmd.Start()
	writer.Close()
	if err != nil {
		output.Close()
		os.RemoveAll(home)
		return nil, nil, err
	}

	done := make(chan struct{})
	go func() {
		cmd.Wait()
		close(done)
	}()
	group := -cmd.Process.Pid
	// The group is ours, so EPERM means only zombies remain (as macOS reports).
	signalGroup := func(sig syscall.Signal) error {
		if err := syscall.Kill(group, sig); err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.EPERM) {
			return err
		}
		return nil
	}
	stop := func() error {
		defer os.RemoveAll(home)
		defer output.Close()
		if err := signalGroup(syscall.SIGTERM); err != nil {
			return errors.Join(err, signalGroup(syscall.SIGKILL))
		}
		timer := time.NewTimer(shutdown)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			if err := signalGroup(syscall.SIGKILL); err != nil {
				return err
			}
			<-done
		}
		// Processes the emulator started can outlive it.
		return signalGroup(syscall.SIGKILL)
	}

	listening := make(chan string, 1)
	go readListeningAddress(output, listening)
	timer := time.NewTimer(startup)
	defer timer.Stop()
	select {
	case addr, ok := <-listening:
		if !ok {
			return nil, nil, errors.Join(errors.New("emulator stdout closed before the listening line"), stop())
		}
		if err := validateListeningAddress(addr); err != nil {
			return nil, nil, errors.Join(err, stop())
		}
		conn, err := newEmulatorClient(addr)
		if err != nil {
			return nil, nil, errors.Join(err, stop())
		}
		return conn, func() error { return errors.Join(conn.Close(), stop()) }, nil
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

func validateListeningAddress(addr string) error {
	if socket, ok := strings.CutPrefix(addr, "unix:"); ok {
		if !filepath.IsAbs(socket) || strings.ContainsRune(socket, 0) {
			return errors.New("emulator Unix socket path must be absolute")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(addr)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host != "127.0.0.1" || portErr != nil || portNumber == 0 {
		return errors.New("emulator listening address must be 127.0.0.1 with a nonzero numeric port")
	}
	return nil
}

func newEmulatorClient(addr string, options ...grpc.DialOption) (*grpc.ClientConn, error) {
	defaults := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithNoProxy(),
		grpc.WithDisableServiceConfig(),
		grpc.WithDisableRetry(),
		grpc.WithStatsHandler(statusTracker{}),
	}
	target := "passthrough:///" + addr
	if socket, ok := strings.CutPrefix(addr, "unix:"); ok {
		target = (&url.URL{Scheme: "unix", Path: socket}).String()
	}
	return grpc.NewClient(target, append(defaults, options...)...)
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
