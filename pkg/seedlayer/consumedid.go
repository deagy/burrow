package seedlayer

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// ErrConsumedID is the named refusal for a key ID the daemon already consumed.
//
// Contract §3.6 makes replay of a key ID a local-state property: a consumed ID
// presented again is refused by name, before the KME is contacted, so a replayed
// flight cannot spend a second fetch on the same key.
var ErrConsumedID = errors.New("seedlayer: qkd key id already consumed")

// DefaultConsumedIDCapacity is the default bound of a ConsumedIDStore when the
// caller does not set one. The bound is what keeps the store from growing
// without limit: an unbounded in-memory set is a memory leak.
const DefaultConsumedIDCapacity = 1024

// ConsumedIDStore is the daemon-scoped consumed-key-ID store of contract §3.6.
//
// Scope: one store per daemon. It remembers every QKD key ID the daemon has
// already consumed, across every session the daemon serves, so a key ID handed
// out in one session cannot be fetched again in a later one.
//
// Bound: the store holds at most Capacity IDs (DefaultConsumedIDCapacity when
// the caller passes zero or a negative capacity). When it is full, the oldest
// entry is evicted to make room for the newest — a FIFO bound. The eviction
// rule is stated rather than hidden: beyond the bound, an evicted ID may be
// presented again, which is the bounded-memory trade the contract accepts.
//
// Restart: the store is file-backed at Path and persists across a restart. IDs
// are loaded when the store is created and rewritten whenever one is consumed,
// so an empty-on-restart set — which would reopen a replay window — never
// happens. The rewrite is atomic (temp file plus rename), so a crash mid-write
// leaves the previous state intact.
//
// IDs are remembered in canonical form (canonicalKeyID), so a UUID spelled in
// two cases cannot slip the same key through the store twice.
type ConsumedIDStore struct {
	mu       sync.Mutex
	path     string
	capacity int
	order    []string // canonical IDs, oldest first
	set      map[string]struct{}
}

// NewConsumedIDStore returns the daemon's consumed-ID store backed by the file
// at path, holding at most capacity IDs. A capacity of zero or below uses
// DefaultConsumedIDCapacity. Existing IDs at path are loaded; a missing file
// starts empty (a fresh daemon), and an unreadable file is an error rather than
// a silent empty store, which would reopen the replay window.
func NewConsumedIDStore(path string, capacity int) (*ConsumedIDStore, error) {
	if path == "" {
		return nil, fmt.Errorf("seedlayer: consumed-id store requires a backing file path")
	}
	if capacity <= 0 {
		capacity = DefaultConsumedIDCapacity
	}
	s := &ConsumedIDStore{
		path:     path,
		capacity: capacity,
		order:    make([]string, 0, capacity),
		set:      make(map[string]struct{}),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// load reads the persisted IDs from the backing file. A missing file is an
// empty store; every other read failure is returned, because a store that
// silently starts empty after a restart reopens the replay window the contract
// forbids.
func (s *ConsumedIDStore) load() error {
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("seedlayer: consumed-id store %q: %w", s.path, err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		canonical := canonicalKeyID(line)
		if _, seen := s.set[canonical]; seen {
			continue
		}
		s.set[canonical] = struct{}{}
		s.order = append(s.order, canonical)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("seedlayer: consumed-id store %q: %w", s.path, err)
	}
	return nil
}

// Consume records keyID as consumed by this daemon. A key ID the daemon already
// consumed is refused with ErrConsumedID before anything else happens, so the
// KME is never contacted for a replayed ID. Recording is persist-first: the
// backing file is rewritten before Consume returns, so a restart cannot lose a
// consumed ID. When the store is full, the oldest entry is evicted to make room
// (the stated FIFO bound).
func (s *ConsumedIDStore) Consume(keyID string) error {
	canonical := canonicalKeyID(keyID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, consumed := s.set[canonical]; consumed {
		return fmt.Errorf("%w: %s", ErrConsumedID, canonical)
	}
	if len(s.order) >= s.capacity {
		oldest := s.order[0]
		s.order = s.order[1:]
		delete(s.set, oldest)
	}
	s.order = append(s.order, canonical)
	s.set[canonical] = struct{}{}
	return s.persist()
}

// IsConsumed reports whether keyID has already been consumed by this daemon.
// The comparison is on the canonical spelling, so it answers for every spelling
// of the same UUID.
func (s *ConsumedIDStore) IsConsumed(keyID string) bool {
	canonical := canonicalKeyID(keyID)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, consumed := s.set[canonical]
	return consumed
}

// Len reports how many key IDs the store currently holds.
func (s *ConsumedIDStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.order)
}

// Capacity reports the bound the store holds.
func (s *ConsumedIDStore) Capacity() int {
	return s.capacity
}

// Path reports the backing file the store persists to.
func (s *ConsumedIDStore) Path() string {
	return s.path
}

// Last reports the most recently consumed canonical key ID, or the empty
// string when no ID has been consumed. The order slice is oldest-first and
// Consume appends, so the final entry is always the newest consumption —
// including a consumption whose fetch then failed, because recording happens
// before the fetch runs.
func (s *ConsumedIDStore) Last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.order) == 0 {
		return ""
	}
	return s.order[len(s.order)-1]
}

// persist rewrites the backing file atomically: the whole bounded set is written
// to a temp file beside it, then renamed over the original. A crash mid-write
// leaves the previous state intact rather than a half-written store.
func (s *ConsumedIDStore) persist() error {
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("seedlayer: consumed-id store %q: %w", tmp, err)
	}
	w := bufio.NewWriter(f)
	for _, id := range s.order {
		if _, err := fmt.Fprintln(w, id); err != nil {
			_ = f.Close()
			return fmt.Errorf("seedlayer: consumed-id store %q: %w", tmp, err)
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return fmt.Errorf("seedlayer: consumed-id store %q: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("seedlayer: consumed-id store %q: %w", tmp, err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("seedlayer: consumed-id store %q: %w", s.path, err)
	}
	return nil
}
