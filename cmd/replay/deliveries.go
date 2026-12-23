package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/receiver"
	"github.com/toshi0607/agent-factory/internal/recording"
)

const (
	// Every scenario starts at the same virtual time.
	virtualStart = "2026-01-01T00:00:00Z"
	// awaitStep is how far AwaitDeliveries moves the clock between checks.
	awaitStep = 250 * time.Millisecond
	// advanceLimit is real time. An advance waits for its deliveries, and the
	// policy allows a dispatch deadline of 30 s.
	advanceLimit = 40 * time.Second

	// cmd/emubox accepts exactly these names in one directory.
	adminSocket    = "admin.sock"
	receiverSocket = "recv.sock"
)

// harnessLimit is real time for one harness step with all its advances.
var harnessLimit = time.Minute

var errClock = errors.New("the emulator clock could not be moved")

// deliveryEnv is what the emulator of a service with deliveries needs from the
// host: a receiver for its outbound requests and control of its clock.
type deliveryEnv struct {
	dir      string
	receiver *receiver.Receiver
	server   *http.Server
	admin    *http.Client
	redactor *recording.Redactor
}

// newDeliveryEnv opens the receiver socket, which must exist before the
// emulator starts. A nonempty socketDir becomes the parent of the sockets, so
// that emubox can mount them.
func newDeliveryEnv(socketDir string) (*deliveryEnv, error) {
	dir, err := os.MkdirTemp(socketDir, "d-")
	if err != nil {
		return nil, errors.New("cannot create the delivery socket directory")
	}
	recv := receiver.New(harness.ExampleReceiverBase, recording.ExampleRun)
	e := &deliveryEnv{
		dir: dir, receiver: recv,
		server: &http.Server{
			Handler: recv, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10,
			ErrorLog: log.New(io.Discard, "", 0),
		},
		redactor: recording.NewRedactor(map[string]string{recv.Address(): harness.ReceiverVariable}),
	}
	e.admin = &http.Client{Timeout: advanceLimit, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// The emulator can write to this directory, so it must not be able to
			// point the client at another socket.
			socket := filepath.Join(dir, adminSocket)
			if err := checkSocketPath(socket, dir); err != nil {
				return nil, err
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socket)
		},
	}}
	socket := filepath.Join(dir, receiverSocket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		os.RemoveAll(dir)
		return nil, errors.New("cannot open the delivery receiver socket")
	}
	// The directory is private. The socket itself must also admit the
	// container's user, which differs from ours when replay runs as root.
	if err := os.Chmod(socket, 0o666); err != nil {
		listener.Close()
		os.RemoveAll(dir)
		return nil, errors.New("cannot open the delivery receiver socket")
	}
	go e.server.Serve(listener)
	return e, nil
}

func (e *deliveryEnv) args() []string {
	return []string{
		"-clock", "virtual", "-clock-start", virtualStart,
		"-admin", "unix:" + filepath.Join(e.dir, adminSocket),
		"-dispatch-via", "unix:" + filepath.Join(e.dir, receiverSocket),
	}
}

func (e *deliveryEnv) close() error {
	return errors.Join(e.server.Close(), os.RemoveAll(e.dir))
}

// clockCall sends one admin request and returns the emulator's time.
func (e *deliveryEnv) clockCall(ctx context.Context, method, path string, body any) (time.Time, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://admin"+path, bytes.NewReader(data))
	if err != nil {
		return time.Time{}, err
	}
	resp, err := e.admin.Do(req)
	if err != nil {
		return time.Time{}, errClock
	}
	defer resp.Body.Close()
	var reply struct {
		Now time.Time `json:"now"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&reply) != nil || reply.Now.IsZero() {
		return time.Time{}, errClock
	}
	return reply.Now, nil
}

func (e *deliveryEnv) now(ctx context.Context) (time.Time, error) {
	return e.clockCall(ctx, http.MethodGet, "/clock", nil)
}

// advance returns once every timer due in d and its delivery have finished.
func (e *deliveryEnv) advance(ctx context.Context, d time.Duration) error {
	_, err := e.clockCall(ctx, http.MethodPost, "/clock/advance", map[string]string{"duration": d.String()})
	return err
}

// run performs a harness step on the virtual clock.
func (e *deliveryEnv) run(ctx context.Context, rpc string, request proto.Message) (proto.Message, error) {
	if err := harness.CheckRequest(rpc, request); err != nil {
		return nil, err
	}
	if rpc == harness.Sleep {
		d, _ := harness.Duration(request, "duration")
		return harness.NewMessage("SleepResponse"), e.advance(ctx, d)
	}
	count := harness.Count(request)
	wait, _ := harness.Duration(request, "max_wait")
	for len(e.receiver.Records()) < count && wait > 0 {
		step := min(awaitStep, wait)
		if err := e.advance(ctx, step); err != nil {
			return nil, err
		}
		wait -= step
	}
	return receiver.Deliveries(e.receiver.Records(), recording.ExampleRun), nil
}

// redact replaces the receiver address as the recorder does.
func (e *deliveryEnv) redact(step *recording.Step) error {
	data, err := json.Marshal(step)
	if err == nil {
		data, err = e.redactor.Redact(data)
	}
	if err != nil {
		return fmt.Errorf("redact step: %w", err)
	}
	clean := recording.Step{}
	if err := json.Unmarshal(data, &clean); err != nil {
		return fmt.Errorf("redact step: %w", err)
	}
	*step = clean
	return nil
}

func emulatorArgs(base []string, env *deliveryEnv) []string {
	if env == nil {
		return base
	}
	return append(slices.Clone(base), env.args()...)
}
