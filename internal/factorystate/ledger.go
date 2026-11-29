package factorystate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"math/rand/v2"
	"slices"
	"time"
)

const (
	LedgerMonthLayout = "2006-01"
	ledgerAttempts    = 5
	ledgerPrefix      = "ledger/external-calls/"
	maxLedgerBytes    = 1 << 20
)

type ledger struct {
	Month   string                 `json:"month"`
	Entries map[string]ledgerEntry `json:"entries"`
}

type ledgerEntry struct {
	Reserved   map[string]int `json:"reserved"`
	Used       map[string]int `json:"used"`
	ReservedAt time.Time      `json:"reserved_at"`
	SettledAt  *time.Time     `json:"settled_at"`
	ReservationMeta
}

type ReservationMeta struct {
	RunID      string `json:"run_id"`
	RunAttempt string `json:"run_attempt"`
}

type ErrOverBudget struct {
	Category  string
	Committed *big.Int // Settled usage can exceed the reservation and the monthly limit.
	Limit     int
}

func (e *ErrOverBudget) Error() string {
	return fmt.Sprintf("monthly budget exhausted for %s (committed %s, limit %d)", e.Category, e.Committed, e.Limit)
}

type ErrAlreadyReserved struct{ WorkID string }

func (e *ErrAlreadyReserved) Error() string { return "work ID already reserved: " + e.WorkID }

type ErrOverUsed struct {
	Category       string
	Used, Reserved int
}

func (e *ErrOverUsed) Error() string {
	return fmt.Sprintf("usage exceeded reservation for %q (used %d, reserved %d)", e.Category, e.Used, e.Reserved)
}

// ValidLedgerMonth checks the YYYY-MM month used to identify a ledger.
func ValidLedgerMonth(month string) bool {
	_, err := time.Parse(LedgerMonthLayout, month)
	return err == nil
}

func ledgerObject(month string) string { return ledgerPrefix + month + ".json" }

// Reserve commits the requested amounts against the monthly limits.
func (s *Store) Reserve(ctx context.Context, month, workID string, amounts, monthly map[string]int, meta ReservationMeta) error {
	categories := slices.Sorted(maps.Keys(amounts))
	for _, category := range categories {
		if category == "" || amounts[category] <= 0 {
			return errors.New("reservations require a category and a positive amount")
		}
		if monthly[category] <= 0 {
			return fmt.Errorf("no positive monthly limit for %q", category)
		}
	}
	if amounts == nil {
		amounts = make(map[string]int)
	}
	return s.updateLedger(ctx, month, workID, func(l ledger) (bool, error) {
		if _, exists := l.Entries[workID]; exists {
			return false, &ErrAlreadyReserved{WorkID: workID}
		}
		for _, category := range categories {
			var committed, count big.Int
			for entry := range maps.Values(l.Entries) {
				counts := entry.Reserved
				if entry.SettledAt != nil {
					counts = entry.Used
				}
				committed.Add(&committed, count.SetInt64(int64(counts[category])))
			}
			if committed.Cmp(count.SetInt64(int64(monthly[category]-amounts[category]))) > 0 {
				return false, &ErrOverBudget{Category: category, Committed: &committed, Limit: monthly[category]}
			}
		}
		l.Entries[workID] = ledgerEntry{
			Reserved: amounts, ReservedAt: s.now().UTC().Truncate(time.Second), ReservationMeta: meta,
		}
		return true, nil
	})
}

// Settle records usage once. Excess usage is reported after it is written.
func (s *Store) Settle(ctx context.Context, month, workID string, used map[string]int) (bool, error) {
	if used == nil {
		used = make(map[string]int)
	}
	var found bool
	var overUsed *ErrOverUsed
	err := s.updateLedger(ctx, month, workID, func(l ledger) (bool, error) {
		entry, exists := l.Entries[workID]
		found, overUsed = exists, nil
		if !found || entry.SettledAt != nil {
			return false, nil
		}
		for _, category := range slices.Sorted(maps.Keys(used)) {
			if category == "" || used[category] < 0 {
				return false, errors.New("usage requires a category and a non-negative count")
			}
			if overUsed == nil && used[category] > entry.Reserved[category] {
				overUsed = &ErrOverUsed{Category: category, Used: used[category], Reserved: entry.Reserved[category]}
			}
		}
		entry.Used = used
		entry.SettledAt = new(s.now().UTC().Truncate(time.Second))
		l.Entries[workID] = entry
		return true, nil
	})
	if err == nil && overUsed != nil {
		err = overUsed
	}
	return found, err
}

func (s *Store) updateLedger(ctx context.Context, month, workID string, change func(ledger) (bool, error)) error {
	if !ValidLedgerMonth(month) || !ValidWorkID(workID) {
		return errors.New("ledger requires a valid month and work ID")
	}
	name := ledgerObject(month)
	for attempt := range ledgerAttempts {
		if attempt > 0 {
			base := (50 * time.Millisecond) << (attempt - 1)
			if err := s.objects.google.sleep(ctx, base+rand.N(base)); err != nil {
				return err
			}
		}
		data, generation, found, err := s.objects.Get(ctx, name)
		if err != nil {
			return err
		}
		l := ledger{Month: month, Entries: make(map[string]ledgerEntry)}
		if found {
			l, err = decodeLedger(data, month)
			if err != nil {
				return err
			}
		}
		changed, err := change(l)
		if err != nil || !changed {
			return err
		}
		data, err = json.Marshal(l)
		if err != nil {
			return errors.New("could not encode the monthly ledger")
		}
		conflict, ambiguous, err := s.objects.upload(ctx, name, data, generation)
		if ambiguous {
			written, _, resolveErr := s.objects.resolve(ctx, name, data, err)
			if resolveErr != nil {
				return resolveErr
			}
			if written {
				return nil
			}
		}
		if !conflict {
			return err
		}
	}
	return errors.New("monthly ledger changed during all write attempts")
}

func decodeLedger(data []byte, month string) (ledger, error) {
	fields, err := ledgerFields[json.RawMessage](data)
	var storedMonth string
	if err != nil || len(fields) != 2 || json.Unmarshal(fields["month"], &storedMonth) != nil || storedMonth != month {
		return ledger{}, errMalformedLedger
	}
	entries, err := ledgerFields[json.RawMessage](fields["entries"])
	if err != nil {
		return ledger{}, err
	}
	l := ledger{Month: month, Entries: make(map[string]ledgerEntry, len(entries))}
	for id, raw := range entries {
		entry, err := decodeLedgerEntry(raw)
		if err != nil || !ValidWorkID(id) {
			return ledger{}, errMalformedLedger
		}
		l.Entries[id] = entry
	}
	return l, nil
}

var errMalformedLedger = errors.New("the monthly ledger is malformed")

func decodeLedgerEntry(data []byte) (ledgerEntry, error) {
	fields, err := ledgerFields[json.RawMessage](data)
	if err != nil || len(fields) != 6 {
		return ledgerEntry{}, errMalformedLedger
	}
	var entry ledgerEntry
	if json.Unmarshal(fields["reserved_at"], &entry.ReservedAt) != nil || entry.ReservedAt.IsZero() ||
		json.Unmarshal(fields["settled_at"], &entry.SettledAt) != nil ||
		!bytes.HasPrefix(fields["run_id"], []byte(`"`)) || !bytes.HasPrefix(fields["run_attempt"], []byte(`"`)) ||
		json.Unmarshal(fields["run_id"], &entry.RunID) != nil || json.Unmarshal(fields["run_attempt"], &entry.RunAttempt) != nil {
		return ledgerEntry{}, errMalformedLedger
	}
	entry.Reserved, err = ledgerCounts(fields["reserved"], 1)
	if err != nil {
		return ledgerEntry{}, err
	}
	if entry.SettledAt == nil && bytes.Equal(fields["used"], []byte("null")) {
		return entry, nil
	}
	if entry.SettledAt == nil || entry.SettledAt.IsZero() {
		return ledgerEntry{}, errMalformedLedger
	}
	entry.Used, err = ledgerCounts(fields["used"], 0)
	return entry, err
}

func ledgerCounts(data []byte, minimum int) (map[string]int, error) {
	fields, err := ledgerFields[*int](data)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int, len(fields))
	for category, count := range fields {
		if category == "" || count == nil || *count < minimum {
			return nil, errMalformedLedger
		}
		counts[category] = *count
	}
	return counts, nil
}

// ledgerFields preserves exact field names and rejects duplicates before a
// duplicate entry or count can replace an earlier value.
func ledgerFields[V any](data []byte) (map[string]V, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil, errMalformedLedger
	}
	fields := make(map[string]V)
	for dec.More() {
		token, err := dec.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, errMalformedLedger
		}
		if _, duplicate := fields[name]; duplicate {
			return nil, errMalformedLedger
		}
		var value V
		if err := dec.Decode(&value); err != nil {
			return nil, errMalformedLedger
		}
		fields[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, errMalformedLedger
	}
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return nil, errMalformedLedger
	}
	return fields, nil
}
