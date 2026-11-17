package daemon

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// newTestSession builds a session with the fields the registry tracks.
func newTestSession(id string) *Session {
	now := time.Now()
	return &Session{
		ID:         id,
		RemoteAddr: "127.0.0.1:4444",
		Policy:     "plain",
		StartedAt:  now,
		LastActive: now,
		State:      StateActive,
	}
}

// TestRegistryAddRemove adds a session, reads it back, removes it, and
// requires the registry to be empty afterwards. Remove is idempotent.
func TestRegistryAddRemove(t *testing.T) {
	r := NewRegistry(0)

	if err := r.Add(newTestSession("s1")); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if got := r.Count(); got != 1 {
		t.Fatalf("Count = %d, want 1", got)
	}

	got, ok := r.Get("s1")
	if !ok {
		t.Fatalf("Get missed the registered session")
	}
	if got.ID != "s1" {
		t.Fatalf("Get ID = %q, want %q", got.ID, "s1")
	}
	if got.RemoteAddr != "127.0.0.1:4444" {
		t.Fatalf("Get RemoteAddr = %q, want %q", got.RemoteAddr, "127.0.0.1:4444")
	}
	if got.Policy != "plain" {
		t.Fatalf("Get Policy = %q, want %q", got.Policy, "plain")
	}
	// A v1 session carries no identity or auth method.
	if got.ClientID != "" {
		t.Fatalf("Get ClientID = %q, want empty for a v1 session", got.ClientID)
	}
	if got.AuthMethod != "" {
		t.Fatalf("Get AuthMethod = %q, want empty for a v1 session", got.AuthMethod)
	}
	if got.State != StateActive {
		t.Fatalf("Get State = %q, want %q", got.State, StateActive)
	}
	if got.StartedAt.IsZero() || got.LastActive.IsZero() {
		t.Fatalf("Get returned zero timestamps: %+v", got)
	}

	if _, ok := r.Get("missing"); ok {
		t.Fatalf("Get returned an unregistered session")
	}

	r.Remove("s1")
	if _, ok := r.Get("s1"); ok {
		t.Fatalf("Get returned a removed session")
	}
	if got := r.Count(); got != 0 {
		t.Fatalf("Count after Remove = %d, want 0", got)
	}

	// Remove is idempotent.
	r.Remove("s1")
	r.Remove("never-registered")
	if got := r.Count(); got != 0 {
		t.Fatalf("Count after repeated Remove = %d, want 0", got)
	}

	// A nil session and an empty ID are rejected.
	if err := r.Add(nil); err == nil {
		t.Fatalf("Add accepted a nil session")
	}
	if err := r.Add(&Session{}); err == nil {
		t.Fatalf("Add accepted a session with no ID")
	}
	// A duplicate ID is rejected, so one client cannot occupy two slots.
	if err := r.Add(newTestSession("s2")); err != nil {
		t.Fatalf("Add s2: %v", err)
	}
	if err := r.Add(newTestSession("s2")); err == nil {
		t.Fatalf("Add accepted a duplicate session ID")
	}
	if got := r.Count(); got != 1 {
		t.Fatalf("Count after duplicate Add = %d, want 1", got)
	}
}

// TestRegistryConcurrent drives add, get, list, count, and remove from many
// goroutines at once. Under -race it proves the registry has no unsynchronized
// access to its session map.
func TestRegistryConcurrent(t *testing.T) {
	r := NewRegistry(0)

	const goroutines = 50
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("s%d", i)
			if err := r.Add(newTestSession(id)); err != nil {
				errCh <- fmt.Errorf("goroutine %d Add: %w", i, err)
				return
			}
			if _, ok := r.Get(id); !ok {
				errCh <- fmt.Errorf("goroutine %d Get missed its session", i)
				return
			}
			_ = r.Active()
			_ = r.Count()
			r.Remove(id)
		}(i)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Errorf("concurrent registry use: %v", err)
	}
	if got := r.Count(); got != 0 {
		t.Fatalf("Count after the concurrent run = %d, want 0", got)
	}
	if got := len(r.Active()); got != 0 {
		t.Fatalf("Active after the concurrent run = %d, want 0", got)
	}
}

// TestRegistryMaxClients requires the registry to fail closed at the cap and
// to stay unlimited when the cap is zero.
func TestRegistryMaxClients(t *testing.T) {
	r := NewRegistry(2)

	if err := r.Add(newTestSession("s1")); err != nil {
		t.Fatalf("Add s1: %v", err)
	}
	if err := r.Add(newTestSession("s2")); err != nil {
		t.Fatalf("Add s2: %v", err)
	}

	err := r.Add(newTestSession("s3"))
	if err == nil {
		t.Fatalf("Add accepted a third session at a cap of 2")
	}
	if !errors.Is(err, ErrMaxClients) {
		t.Fatalf("Add over the cap error = %v, want ErrMaxClients", err)
	}
	if got := r.Count(); got != 2 {
		t.Fatalf("Count after the rejected Add = %d, want 2", got)
	}
	if _, ok := r.Get("s3"); ok {
		t.Fatalf("the rejected session was registered anyway")
	}

	// A rejected session must not occupy a slot: removing one frees it.
	r.Remove("s1")
	if err := r.Add(newTestSession("s3")); err != nil {
		t.Fatalf("Add after Remove: %v", err)
	}

	// A cap of zero means unlimited.
	unlimited := NewRegistry(0)
	for i := 0; i < 100; i++ {
		if err := unlimited.Add(newTestSession(fmt.Sprintf("s%d", i))); err != nil {
			t.Fatalf("Add %d on an unlimited registry: %v", i, err)
		}
	}
	if got := unlimited.Count(); got != 100 {
		t.Fatalf("Count on an unlimited registry = %d, want 100", got)
	}
}

// TestRegistrySetDraining requires every active session to become draining
// while staying registered.
func TestRegistrySetDraining(t *testing.T) {
	r := NewRegistry(0)

	for _, id := range []string{"s1", "s2", "s3"} {
		if err := r.Add(newTestSession(id)); err != nil {
			t.Fatalf("Add %s: %v", id, err)
		}
	}
	if got := len(r.Active()); got != 3 {
		t.Fatalf("Active before draining = %d, want 3", got)
	}

	r.SetDraining()

	for _, id := range []string{"s1", "s2", "s3"} {
		got, ok := r.Get(id)
		if !ok {
			t.Fatalf("Get %s missed the session after draining", id)
		}
		if got.State != StateDraining {
			t.Fatalf("Get %s State = %q, want %q", id, got.State, StateDraining)
		}
	}
	if got := len(r.Active()); got != 0 {
		t.Fatalf("Active after draining = %d, want 0", got)
	}
	// Draining sessions are still registered until they are removed.
	if got := r.Count(); got != 3 {
		t.Fatalf("Count after draining = %d, want 3", got)
	}
}

// TestRegistrySessionIdentity requires ClientID and AuthMethod to survive Add,
// Get, and Active, and requires defensive copies in both directions: mutating
// the caller's session after Add and mutating a returned copy must not change
// the registered session.
func TestRegistrySessionIdentity(t *testing.T) {
	r := NewRegistry(0)

	original := &Session{
		ID:         "s1",
		RemoteAddr: "127.0.0.1:5555",
		Policy:     "aesgcm",
		ClientID:   "alice",
		AuthMethod: "mlkem-1024",
		StartedAt:  time.Now(),
		LastActive: time.Now(),
		State:      StateActive,
	}
	if err := r.Add(original); err != nil {
		t.Fatalf("Add: %v", err)
	}

	// The caller mutating its own struct after Add must not affect the registry.
	original.ClientID = "mallory"
	original.AuthMethod = "otp"

	got, ok := r.Get("s1")
	if !ok {
		t.Fatalf("Get missed the registered session")
	}
	if got.ClientID != "alice" {
		t.Fatalf("Get ClientID = %q, want %q", got.ClientID, "alice")
	}
	if got.AuthMethod != "mlkem-1024" {
		t.Fatalf("Get AuthMethod = %q, want %q", got.AuthMethod, "mlkem-1024")
	}

	// Mutating a returned copy must not affect the registry either.
	got.ClientID = "bob"
	got.AuthMethod = "plain"

	again, ok := r.Get("s1")
	if !ok {
		t.Fatalf("Get missed the session after copy mutation")
	}
	if again.ClientID != "alice" {
		t.Fatalf("Get ClientID after copy mutation = %q, want %q", again.ClientID, "alice")
	}
	if again.AuthMethod != "mlkem-1024" {
		t.Fatalf("Get AuthMethod after copy mutation = %q, want %q", again.AuthMethod, "mlkem-1024")
	}

	active := r.Active()
	if len(active) != 1 {
		t.Fatalf("Active = %d sessions, want 1", len(active))
	}
	if active[0].ClientID != "alice" {
		t.Fatalf("Active ClientID = %q, want %q", active[0].ClientID, "alice")
	}
	if active[0].AuthMethod != "mlkem-1024" {
		t.Fatalf("Active AuthMethod = %q, want %q", active[0].AuthMethod, "mlkem-1024")
	}

	// Mutating an Active copy must not affect the registry.
	active[0].ClientID = "carol"
	if again, ok := r.Get("s1"); !ok || again.ClientID != "alice" {
		t.Fatalf("Active copy mutation leaked into the registry: %+v", again)
	}

	// A v1 session is still admitted with empty identity fields.
	if err := r.Add(newTestSession("s2")); err != nil {
		t.Fatalf("Add v1 session: %v", err)
	}
	v1, ok := r.Get("s2")
	if !ok {
		t.Fatalf("Get missed the v1 session")
	}
	if v1.ClientID != "" || v1.AuthMethod != "" {
		t.Fatalf("v1 session has identity fields: ClientID=%q AuthMethod=%q", v1.ClientID, v1.AuthMethod)
	}
}
