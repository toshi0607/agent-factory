// Package recording reads and writes corpus recordings as JSON Lines.
package recording

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	rpccode "google.golang.org/genproto/googleapis/rpc/code"
	_ "google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/toshi0607/agent-factory/internal/scenario"
)

// Header identifies the scenario and recording pass.
type Header struct {
	Scenario       string            `json:"scenario"`
	ScenarioSHA256 string            `json:"scenario_sha256"`
	RecordedAt     time.Time         `json:"recorded_at"`
	Pass           int               `json:"pass"`
	Modules        map[string]string `json:"modules"`
}

// Step captures a request and its outcome, or a resolution failure.
type Step struct {
	ID       string          `json:"id"`
	RPC      string          `json:"rpc"`
	Cleanup  bool            `json:"cleanup,omitzero"`
	Request  json.RawMessage `json:"request,omitempty"`
	Response json.RawMessage `json:"response,omitempty"`
	Error    *RPCError       `json:"error,omitempty"`
	Skipped  string          `json:"skipped,omitempty"`
}

// RPCError captures a gRPC status and its Any details as protojson.
type RPCError struct {
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Details []json.RawMessage `json:"details"`
}

func (h Header) validate() error {
	if h.Scenario == "" {
		return errors.New("scenario is required")
	}
	if _, err := hex.DecodeString(h.ScenarioSHA256); err != nil || len(h.ScenarioSHA256) != 64 {
		return errors.New("scenario_sha256 must contain 64 hex characters")
	}
	if _, offset := h.RecordedAt.Zone(); h.RecordedAt.IsZero() || offset != 0 {
		return errors.New("recorded_at must be an RFC 3339 UTC time")
	}
	if h.Pass != 1 && h.Pass != 2 {
		return errors.New("pass must be 1 or 2")
	}
	if h.Modules == nil {
		return errors.New("modules must be an object")
	}
	return nil
}

func (s *Step) validate(canonical bool) error {
	if s.ID == "" {
		return errors.New("id is required")
	}
	method, err := scenario.Method(s.RPC)
	if err != nil {
		return err
	}
	if s.Skipped != "" {
		variable, ok := strings.CutPrefix(s.Skipped, "unresolved: ")
		if !ok || variable == "" || len(s.Request) != 0 || len(s.Response) != 0 || s.Error != nil {
			return errors.New("skipped requires an unresolved variable and no request or outcome")
		}
		return nil
	}
	s.Request, err = checkProtoJSON(s.Request, dynamicpb.NewMessage(method.Input()), canonical)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	if s.Error == nil {
		s.Response, err = checkProtoJSON(s.Response, dynamicpb.NewMessage(method.Output()), canonical)
		if err != nil {
			return fmt.Errorf("response: %w", err)
		}
		return nil
	}
	if len(s.Response) != 0 {
		return errors.New("response and error are mutually exclusive")
	}
	if code, ok := rpccode.Code_value[s.Error.Code]; !ok || code == int32(rpccode.Code_OK) {
		return fmt.Errorf("invalid error code %q", s.Error.Code)
	}
	if s.Error.Details == nil {
		return errors.New("error.details must be an array")
	}
	for i, detail := range s.Error.Details {
		s.Error.Details[i], err = checkProtoJSON(detail, &anypb.Any{}, canonical)
		if err != nil {
			return fmt.Errorf("error.details[%d]: %w", i, err)
		}
	}
	return nil
}

func checkProtoJSON(data json.RawMessage, message proto.Message, canonical bool) (json.RawMessage, error) {
	if len(data) == 0 || bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil, errors.New("expected a protobuf JSON value")
	}
	if err := protojson.Unmarshal(data, message); err != nil {
		return nil, err
	}
	if canonical {
		return MarshalProto(message)
	}
	return data, nil
}

// MarshalProto returns protojson with stable key order and spacing.
func MarshalProto(message proto.Message) (json.RawMessage, error) {
	data, err := protojson.Marshal(message)
	if err != nil {
		return nil, err
	}
	value, err := decodeJSON(data)
	if err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func decodeJSON(data []byte) (any, error) {
	var value any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := decodeOne(dec, &value); err != nil {
		return nil, err
	}
	return value, nil
}

func decodeOne(dec *json.Decoder, value any) error {
	if err := dec.Decode(value); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("expected one JSON value on the line")
	}
	return nil
}

// Writer appends validated records to one JSON Lines stream.
type Writer struct {
	dst io.Writer
}

// NewWriter writes the header and returns a writer for subsequent step lines.
func NewWriter(dst io.Writer, header Header) (*Writer, error) {
	header.RecordedAt = header.RecordedAt.UTC()
	if err := header.validate(); err != nil {
		return nil, err
	}
	w := &Writer{dst: dst}
	if err := w.write(header); err != nil {
		return nil, err
	}
	return w, nil
}

// WriteStep validates and appends a step.
func (w *Writer) WriteStep(step Step) error {
	if step.Error != nil {
		rpcErr := *step.Error
		rpcErr.Details = slices.Clone(rpcErr.Details)
		if rpcErr.Details == nil {
			rpcErr.Details = []json.RawMessage{}
		}
		step.Error = &rpcErr
	}
	if err := step.validate(true); err != nil {
		return err
	}
	return w.write(step)
}

func (w *Writer) write(value any) error {
	return json.NewEncoder(w.dst).Encode(value)
}

// Reader validates and streams the steps of a single recording.
type Reader struct {
	Header Header

	src  *bufio.Reader
	line int
}

// NewReader reads and validates a recording header.
func NewReader(src io.Reader) (*Reader, error) {
	r := &Reader{src: bufio.NewReader(src)}
	if err := r.read(&r.Header); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("recording header is missing")
		}
		return nil, err
	}
	if err := r.Header.validate(); err != nil {
		return nil, fmt.Errorf("line 1: %w", err)
	}
	return r, nil
}

// Next reads the next step or returns io.EOF at the end of the recording.
func (r *Reader) Next() (Step, error) {
	var step Step
	if err := r.read(&step); err != nil {
		return Step{}, err
	}
	if err := step.validate(false); err != nil {
		return Step{}, fmt.Errorf("line %d: %w", r.line, err)
	}
	return step, nil
}

func (r *Reader) read(value any) error {
	line, err := r.src.ReadBytes('\n')
	if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
		return err
	}
	r.line++
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := decodeOne(dec, value); err != nil {
		return fmt.Errorf("line %d: %v", r.line, err)
	}
	return nil
}
