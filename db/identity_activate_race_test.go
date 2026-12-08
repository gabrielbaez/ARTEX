package db

import (
	"errors"
	"sync"
	"testing"
)

// Many activations of one tested draft at once end in exactly one active
// provider and one winner.
func TestActivateDraftRace(t *testing.T) {
	f := activationSetup(t, "activate_race")
	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = f.d.ActivateDraft(f.draft.Revision, f.caller.ID)
		}()
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, ErrNotTested):
			t.Errorf("an activation failed with %v, want success or ErrNotTested", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d activations won, want 1", won)
	}
	var active, other int
	if err := f.d.QueryRow(`SELECT count(*) FILTER (WHERE state='active'), count(*) FILTER (WHERE state<>'active') FROM identity_providers`).Scan(&active, &other); err != nil {
		t.Fatal(err)
	}
	if active != 1 || other != 0 || f.auditCount(t) != 1 {
		t.Errorf("%d active, %d other providers, %d audit events; want 1, 0, 1", active, other, f.auditCount(t))
	}
}
