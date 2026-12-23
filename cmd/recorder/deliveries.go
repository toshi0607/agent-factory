package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"maps"
	"strings"
	"time"

	rpccode "google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/toshi0607/agent-factory/internal/harness"
	"github.com/toshi0607/agent-factory/internal/receiver"
	"github.com/toshi0607/agent-factory/internal/recording"
)

// receiverPoll is the pause between two reads of the receiver log.
var receiverPoll = time.Second

const (
	receiverStep  = "receiver"
	reasonAddress = "the gateway returned an unexpected receiver address"
)

// openReceiver gives the scenario its own receiver log. Reading the empty log
// first shows that the receiver works before the scenario calls any service,
// and returns the address, which only the gateway is configured with. The key
// and the address are redacted from here on. The returned function restores the
// recorder for the next scenario.
func (r *recorder) openReceiver(ctx context.Context, name string) (restore func(), err error) {
	var random [32]byte
	rand.Read(random[:]) // Never fails.
	key := hex.EncodeToString(random[:])
	vars, redactor := r.vars, r.redactor
	restore = func() { r.vars, r.redactor, r.receiverKey = vars, redactor, "" }

	response, err := r.callReceiver(ctx, harness.ReadLog, key)
	if err != nil {
		return restore, r.receiverFailure(ctx, name, receiverStep, err)
	}
	address := response.Get(response.Descriptor().Fields().ByName("address")).String()
	hash := harness.KeyHash(key)
	suffix := harness.ReceiverAddress("", r.vars.Run, hash)
	base, found := strings.CutSuffix(address, suffix)
	if canonical, err := harness.ParseReceiverBase(base); !found || err != nil || canonical != base {
		r.result.Incomplete = true
		return restore, r.invalid(name, receiverStep, reasonAddress)
	}
	// Parts of the address get the values that replay uses.
	pairs := maps.Clone(r.identifiers)
	pairs[address] = harness.ReceiverVariable
	pairs[base] = harness.ExampleReceiverBase
	pairs[strings.TrimPrefix(base, "https://")] = strings.TrimPrefix(harness.ExampleReceiverBase, "https://")
	pairs[hash] = harness.KeyHash("")
	pairs[key] = strings.Repeat("0", len(key))
	r.redactor, r.vars.Receiver, r.receiverKey = recording.NewRedactor(pairs), address, key
	return restore, nil
}

// closeReceiver deletes the log. The receiver drops it after an hour anyway, so
// a failure is reported without failing the scenario.
func (r *recorder) closeReceiver(ctx context.Context) {
	if _, err := r.callReceiver(ctx, harness.DeleteLog, r.receiverKey); err != nil {
		r.result.ReceiverLogsLeft++
	}
}

// callReceiver goes through the gateway, the recorder's only connection. It
// spends no budget and is not counted as a call.
func (r *recorder) callReceiver(ctx context.Context, rpc, key string) (*dynamicpb.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, callLimit)
	defer cancel()
	response := harness.NewMessage("ReadLogResponse")
	return response, r.conn.Invoke(ctx, rpc, wrapperspb.String(key), response)
}

func (r *recorder) receiverFailure(ctx context.Context, name, step string, err error) error {
	if ctx.Err() != nil {
		r.stop()
		return errStopped
	}
	if r.refused(name, step, err) {
		return errRefused
	}
	r.result.Incomplete = true
	r.result.Transient = append(r.result.Transient, transient{r.safe(name), r.safe(step), rpccode.Code(status.Code(err)).String()})
	return errTransient
}

// harnessStep performs a pseudo-RPC in real time.
func (r *recorder) harnessStep(ctx context.Context, name, step, rpc string, request proto.Message) (proto.Message, error) {
	if harness.CheckRequest(rpc, request) != nil {
		return nil, r.invalid(name, step, reasonRequest)
	}
	if rpc == harness.Sleep {
		d, _ := harness.Duration(request, "duration")
		if !pause(ctx, d) {
			r.stop()
			return nil, errStopped
		}
		return harness.NewMessage("SleepResponse"), nil
	}
	count := harness.Count(request)
	wait, _ := harness.Duration(request, "max_wait")
	deadline := time.Now().Add(wait)
	for {
		response, err := r.callReceiver(ctx, harness.ReadLog, r.receiverKey)
		var records []receiver.Record
		if err == nil {
			records, err = receiver.ParseLog(response.Get(response.Descriptor().Fields().ByName("log")).Bytes())
		}
		remaining := time.Until(deadline)
		if err == nil && (len(records) >= count || remaining <= 0) {
			return receiver.Deliveries(records, r.vars.Run), nil
		}
		// A failed read is repeated until the wait is over, but a refusal is final.
		if err != nil && (remaining <= 0 || ctx.Err() != nil || strings.HasPrefix(status.Convert(err).Message(), "gateway refused:")) {
			return nil, r.receiverFailure(ctx, name, step, err)
		}
		if !pause(ctx, min(receiverPoll, remaining)) {
			r.stop()
			return nil, errStopped
		}
	}
}

func pause(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
