package factorystate

import (
	"encoding/json"
	"errors"
	"maps"
	"math"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

const novemberLedger = "ledger/external-calls/2026-11.json"

func readFakeLedger(t *testing.T, f *fakeGoogle, name string) ledger {
	t.Helper()
	var l ledger
	if err := json.Unmarshal(f.objects[name].data, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestLedgerReserve(t *testing.T) {
	f := newFake(t)
	s := f.store(t)
	ctx := t.Context()
	monthly := map[string]int{"read": 3, "write": 2}
	meta := ReservationMeta{RunID: "42", RunAttempt: "2"}
	for _, tc := range []struct {
		month, id string
		amounts   map[string]int
		want      string
	}{
		{"2026-11", "one", map[string]int{"read": 2, "write": 1}, ""},
		{"2026-11", "one", map[string]int{"read": 1}, "duplicate"},
		{"2026-11", "two", map[string]int{"read": 1}, ""},
		{"2026-11", "three", map[string]int{"read": 1, "write": 1}, "limit"},
		{"2026-11", "four", map[string]int{"write": 1}, ""},
		{"2026-12", "one", map[string]int{"read": 3, "write": 2}, ""},
	} {
		err := s.Reserve(ctx, tc.month, tc.id, tc.amounts, monthly, meta)
		switch tc.want {
		case "duplicate":
			dup, ok := errors.AsType[*ErrAlreadyReserved](err)
			if !ok || dup.WorkID != tc.id {
				t.Fatalf("Reserve duplicate = %v", err)
			}
		case "limit":
			over, ok := errors.AsType[*ErrOverBudget](err)
			if !ok || over.Category != "read" || over.Committed.String() != "3" || over.Limit != 3 {
				t.Fatalf("Reserve over limit = %v", err)
			}
		default:
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	const want = `{"month":"2026-11","entries":{"four":{"reserved":{"write":1},"used":null,"reserved_at":"2026-11-28T09:00:00Z","settled_at":null,"run_id":"42","run_attempt":"2"},"one":{"reserved":{"read":2,"write":1},"used":null,"reserved_at":"2026-11-28T09:00:00Z","settled_at":null,"run_id":"42","run_attempt":"2"},"two":{"reserved":{"read":1},"used":null,"reserved_at":"2026-11-28T09:00:00Z","settled_at":null,"run_id":"42","run_attempt":"2"}}}`
	if got := string(f.objects[novemberLedger].data); got != want {
		t.Errorf("November ledger = %s, want %s", got, want)
	}
	december := readFakeLedger(t, f, "ledger/external-calls/2026-12.json")
	if december.Month != "2026-12" || len(december.Entries) != 1 || !maps.Equal(december.Entries["one"].Reserved, monthly) {
		t.Errorf("December ledger = %+v", december)
	}
}

func TestLedgerSettle(t *testing.T) {
	f := newFake(t)
	s := f.store(t)
	ctx := t.Context()
	monthly := map[string]int{"read": 3}
	reserve := func(id string, amount int) error {
		return s.Reserve(ctx, "2026-11", id, map[string]int{"read": amount}, monthly, ReservationMeta{})
	}
	if found, err := s.Settle(ctx, "2026-11", "unknown", nil); found || err != nil || len(f.objects) != 0 {
		t.Fatalf("Settle absent ledger = %t, %v", found, err)
	}
	if err := reserve("one", 3); err != nil {
		t.Fatal(err)
	}
	before := f.objects[novemberLedger].generation
	if found, err := s.Settle(ctx, "2026-11", "unknown", nil); found || err != nil || f.objects[novemberLedger].generation != before {
		t.Fatalf("Settle unknown entry = %t, %v", found, err)
	}
	if found, err := s.Settle(ctx, "2026-11", "one", map[string]int{"read": 1}); !found || err != nil {
		t.Fatalf("Settle one = %t, %v", found, err)
	}
	entry := readFakeLedger(t, f, novemberLedger).Entries["one"]
	if entry.SettledAt == nil || !entry.SettledAt.Equal(f.now) || entry.Used["read"] != 1 || entry.Reserved["read"] != 3 {
		t.Fatalf("settled entry = %+v", entry)
	}
	before = f.objects[novemberLedger].generation
	if found, err := s.Settle(ctx, "2026-11", "one", map[string]int{"read": 5}); !found || err != nil || f.objects[novemberLedger].generation != before {
		t.Fatalf("Settle twice = %t, %v", found, err)
	}
	if err := reserve("two", 2); err != nil {
		t.Fatal(err)
	}
	found, err := s.Settle(ctx, "2026-11", "two", map[string]int{"read": 4})
	over, ok := errors.AsType[*ErrOverUsed](err)
	if !found || !ok || *over != (ErrOverUsed{Category: "read", Used: 4, Reserved: 2}) {
		t.Fatalf("Settle over reserved = %t, %v", found, err)
	}
	if got := readFakeLedger(t, f, novemberLedger).Entries["two"].Used["read"]; got != 4 {
		t.Fatalf("recorded usage = %d, want 4", got)
	}
	if over, ok := errors.AsType[*ErrOverBudget](reserve("three", 1)); !ok || over.Committed.String() != "5" {
		t.Fatalf("reservation after overuse = %v", over)
	}
}

func TestLedgerRetries(t *testing.T) {
	for _, tc := range []struct {
		name         string
		settle       bool
		conflicts    int
		wantWrites   int
		wantConflict bool
	}{
		{"create race", false, 1, 2, false},
		{"settle race", true, 1, 2, false},
		{"retry limit", false, 5, 5, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			s := f.store(t)
			amounts := map[string]int{"read": 1}
			monthly := map[string]int{"read": 2}
			reserve := func(id string) error {
				return s.Reserve(t.Context(), "2026-11", id, amounts, monthly, ReservationMeta{})
			}
			if tc.settle {
				if err := reserve("mine"); err != nil {
					t.Fatal(err)
				}
			}
			var writes int
			f.override = func(req *http.Request) *http.Response {
				if req.URL.Host != "storage.googleapis.com" || req.Method != http.MethodPost {
					return nil
				}
				writes++
				before := f.objects[novemberLedger]
				if got := req.URL.Query().Get("ifGenerationMatch"); got != strconv.FormatInt(before.generation, 10) {
					t.Fatalf("ifGenerationMatch = %s, want %d", got, before.generation)
				}
				if writes > tc.conflicts {
					return nil
				}
				l := ledger{Month: "2026-11", Entries: make(map[string]ledgerEntry)}
				if before.generation != 0 {
					l = readFakeLedger(t, f, novemberLedger)
				}
				l.Entries["other"] = ledgerEntry{Reserved: amounts, ReservedAt: f.now}
				data, err := json.Marshal(l)
				if err != nil {
					t.Fatal(err)
				}
				f.nextGen++
				f.objects[novemberLedger] = fakeObject{data: data, generation: f.nextGen}
				return response(http.StatusPreconditionFailed, nil, "")
			}
			var err error
			if tc.settle {
				_, err = s.Settle(t.Context(), "2026-11", "mine", nil)
			} else {
				err = reserve("mine")
			}
			if (err != nil) != tc.wantConflict || writes != tc.wantWrites || len(f.sleeps) != writes-1 {
				t.Fatalf("operation = %v after %d writes and waits %v", err, writes, f.sleeps)
			}
			for i, wait := range f.sleeps {
				base := (50 * time.Millisecond) << i
				if wait < base || wait >= 2*base {
					t.Fatalf("retry %d backoff = %v", i, wait)
				}
			}
			l := readFakeLedger(t, f, novemberLedger)
			mine, exists := l.Entries["mine"]
			if l.Entries["other"].Reserved["read"] != 1 || exists == tc.wantConflict || (tc.settle && (mine.SettledAt == nil || mine.Used == nil)) {
				t.Fatalf("ledger after conflict = %+v", l)
			}
		})
	}
}

func TestLedgerRejectsInvalidObjectsAndSize(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"syntax", `{`},
		{"trailing document", `{"month":"2026-11","entries":{}} {}`},
		{"wrong month", `{"month":"2026-12","entries":{}}`},
		{"unknown field", `{"month":"2026-11","entries":{},"extra":null}`},
		{"wrong case", `{"MONTH":"2026-11","entries":{}}`},
		{"duplicate field", `{"month":"2026-12","month":"2026-11","entries":{}}`},
		{"unknown entry field", `{"month":"2026-11","entries":{"work":{"extra":null}}}`},
		{"duplicate count", `{"month":"2026-11","entries":{"work":{"reserved":{"read":3,"read":1},"used":null,"reserved_at":"2026-11-28T09:00:00Z","settled_at":null,"run_id":"","run_attempt":""}}}`},
		{"null used count", `{"month":"2026-11","entries":{"work":{"reserved":{"read":3},"used":{"read":null},"reserved_at":"2026-11-28T09:00:00Z","settled_at":"2026-11-28T09:01:00Z","run_id":"","run_attempt":""}}}`},
		{"null entries", `{"month":"2026-11","entries":null}`},
		{"null entry", `{"month":"2026-11","entries":{"work":null}}`},
		{"oversize read", strings.Repeat(" ", maxLedgerBytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			s := f.store(t)
			f.objects[novemberLedger] = fakeObject{data: []byte(tc.data), generation: 1}
			if err := s.Reserve(t.Context(), "2026-11", "work", nil, nil, ReservationMeta{}); err == nil ||
				(tc.name == "oversize read" && !strings.Contains(err.Error(), "object exceeds 1048576 bytes")) {
				t.Fatalf("Reserve accepted invalid ledger or returned an unexpected error: %v", err)
			}
			if _, err := s.Settle(t.Context(), "2026-11", "work", nil); err == nil {
				t.Fatal("Settle accepted invalid ledger")
			}
			if f.objects[novemberLedger].generation != 1 {
				t.Fatal("invalid ledger was overwritten")
			}
		})
	}
	f := newFake(t)
	s := f.store(t)
	ctx := t.Context()
	if err := s.Reserve(ctx, "2026-11", "work", nil, nil, ReservationMeta{RunID: strings.Repeat("a", maxLedgerBytes)}); err == nil ||
		!strings.Contains(err.Error(), "object exceeds 1048576 bytes") || len(f.objects) != 0 {
		t.Fatalf("oversize write = %v; object count = %d", err, len(f.objects))
	}
}

func TestLedgerReadsAndWritesAboveOrdinaryObjectLimit(t *testing.T) {
	f := newFake(t)
	s := f.store(t)
	meta := ReservationMeta{RunID: strings.Repeat("a", 64<<10)}
	amounts := map[string]int{"read": 1}
	if err := s.Reserve(t.Context(), "2026-11", "work", amounts, amounts, meta); err != nil {
		t.Fatal(err)
	}
	if got := len(f.objects[novemberLedger].data); got <= 64<<10 {
		t.Fatalf("ledger has %d bytes, want more than 64 KiB", got)
	}
	if found, err := s.Settle(t.Context(), "2026-11", "work", amounts); err != nil || !found {
		t.Fatalf("settle large ledger = %t, %v", found, err)
	}
	entry := readFakeLedger(t, f, novemberLedger).Entries["work"]
	if entry.SettledAt == nil || entry.RunID != meta.RunID || entry.Used["read"] != 1 {
		t.Fatal("large ledger did not preserve its entry through settlement")
	}
}

func TestLedgerAmounts(t *testing.T) {
	f := newFake(t)
	s := f.store(t)
	for _, amounts := range []map[string]int{{"read": 0}, {"read": -1}, {"unknown": 1}} {
		if err := s.Reserve(t.Context(), "2026-11", "work", amounts, map[string]int{"read": 2}, ReservationMeta{}); err == nil || len(f.requests) != 0 {
			t.Fatalf("Reserve %v = %v; requests = %v", amounts, err, f.requests)
		}
	}
	// Multiple settled entries can use more than an int's worth of calls.
	for _, id := range []string{"one", "two"} {
		if err := s.Reserve(t.Context(), "2026-11", id, map[string]int{"read": 1}, map[string]int{"read": math.MaxInt}, ReservationMeta{}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Settle(t.Context(), "2026-11", id, map[string]int{"write": math.MaxInt}); err == nil {
			t.Fatal("Settle accepted overuse without reporting it")
		}
	}
	err := s.Reserve(t.Context(), "2026-11", "three", map[string]int{"write": 1}, map[string]int{"write": math.MaxInt}, ReservationMeta{})
	if over, ok := errors.AsType[*ErrOverBudget](err); !ok || over.Committed.Uint64() != 2*uint64(math.MaxInt) {
		t.Fatalf("Reserve after two overuses = %v", err)
	}
}
