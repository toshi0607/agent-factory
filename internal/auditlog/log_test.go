package auditlog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func fixtureLog(t *testing.T) []byte {
	t.Helper()
	b, err := New("work", "123", "2", "work-1", time.Date(2026, 11, 29, 0, 30, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Append("job", map[string]any{"sha": "abcdef"}); err != nil {
		t.Fatal(err)
	}
	if err := b.Append("judged", map[string]any{"check_passed": true}); err != nil {
		t.Fatal(err)
	}
	data, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	again, err := b.Bytes()
	if err != nil || !bytes.Equal(again, data) || b.Append("late", nil) == nil {
		t.Fatal("closing the log did not freeze it")
	}
	return data
}

func TestRoundTrip(t *testing.T) {
	data := fixtureLog(t)
	lines, err := Verify(data)
	if err != nil || len(lines) != 3 {
		t.Fatalf("Verify: %v, %d lines", err, len(lines))
	}
	wantFirst := `{"seq":1,"time":"2026-11-29T00:30:00Z","stage":"work","run_id":"123","run_attempt":"2","work_id":"work-1","event":"job","data":{"sha":"abcdef"},"prev":""}`
	first, _, _ := bytes.Cut(data, []byte("\n"))
	if string(first) != wantFirst || lines[1].Prev != digest(first) || string(lines[2].Data) != `{"lines":2}` {
		t.Fatalf("unexpected log: %s", data)
	}
}

func TestTampering(t *testing.T) {
	data := fixtureLog(t)
	for i := range data {
		edited := bytes.Clone(data)
		edited[i] ^= 1
		if _, err := Verify(edited); err == nil {
			t.Fatalf("byte edit at offset %d was accepted", i)
		}
	}
	raw := bytes.SplitAfter(data, []byte("\n"))
	for name, changed := range map[string][]byte{
		"removed middle": append(bytes.Clone(raw[0]), raw[2]...),
		"removed end":    bytes.Join(raw[:2], nil),
		"reordered":      bytes.Join([][]byte{raw[1], raw[0], raw[2]}, nil),
		"appended":       bytes.Join([][]byte{data, raw[1]}, nil),
		"end count":      bytes.Replace(data, []byte(`"lines":2`), []byte(`"lines":3`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(changed); err == nil {
				t.Fatal("accepted tampered log")
			}
		})
	}
}

func TestVerifyRunIdentityAndLimits(t *testing.T) {
	data := fixtureLog(t)
	lines, err := Verify(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"stage", "run ID", "run attempt"} {
		t.Run(key, func(t *testing.T) {
			edited := lines[1]
			switch key {
			case "stage":
				edited.Stage = "check"
			case "run ID":
				edited.RunID = "456"
			case "run attempt":
				edited.RunAttempt = "3"
			}
			second, _ := json.Marshal(edited)
			end := lines[2]
			end.Prev = digest(second)
			last, _ := json.Marshal(end)
			first, _, _ := bytes.Cut(data, []byte("\n"))
			if _, err := Verify(bytes.Join([][]byte{first, second, last, nil}, []byte("\n"))); err == nil {
				t.Fatal("accepted mixed runs")
			}
		})
	}
	if _, err := Verify(append(bytes.Repeat([]byte(" "), MaxBytes), '\n')); err == nil {
		t.Fatal("accepted oversized log")
	}
	if _, err := Verify(append(bytes.Repeat([]byte(" "), MaxLineBytes+1), '\n')); err == nil {
		t.Fatal("accepted oversized line")
	}
	b, _ := New("work", "1", "1", "", time.Now())
	if err := b.Append("too_large", map[string]any{"value": strings.Repeat("a", MaxLineBytes)}); err == nil {
		t.Fatal("appended oversized line")
	}
}

func TestObjectName(t *testing.T) {
	for _, stage := range []string{"work", "check", "reflect", "external", "recover", "reconcile"} {
		if got, err := ObjectName("2026-11", "123", "2", stage); err != nil ||
			got != fmt.Sprintf("audit/2026-11/123-2-%s.jsonl", stage) {
			t.Fatalf("ObjectName = %q, %v", got, err)
		}
	}
	for _, values := range [][4]string{
		{"2026-00", "1", "1", "work"}, {"2026-13", "1", "1", "work"}, {"26-11", "1", "1", "work"},
		{"2026-11", "../1", "1", "work"}, {"2026-11", "1", "", "work"}, {"2026-11", "1", "2a", "work"},
		{"2026-11", "1", "1", "WORK"}, {"2026-11", "1", "1", "notify"},
	} {
		if got, err := ObjectName(values[0], values[1], values[2], values[3]); err == nil {
			t.Errorf("accepted invalid object name %q", got)
		}
	}
}
