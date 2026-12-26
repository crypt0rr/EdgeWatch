package notify

import (
	"context"
	"errors"
	"fmt"
	"path"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
)

// claimOrder returns the IDs of due in the order in which they get a worker
// when no send ends.
func claimOrder(turns *deliveryTurns, due []store.DueDelivery) []int64 {
	var order []int64
	claimed := map[int64]bool{}
	for {
		index := turns.next(due, func(delivery store.DueDelivery) bool { return claimed[delivery.ID] })
		if index < 0 {
			return order
		}
		turns.start(due[index])
		claimed[due[index].ID] = true
		order = append(order, due[index].ID)
	}
}

func TestDeliveryTurns(t *testing.T) {
	due := []store.DueDelivery{
		{ID: 1, TenantID: "a", Destination: "a1"},
		{ID: 2, TenantID: "a", Destination: "a1"},
		{ID: 3, TenantID: "a", Destination: "a1"},
		{ID: 4, TenantID: "a", Destination: "a2"},
		{ID: 5, TenantID: "b", Destination: "b1"},
		{ID: 6, TenantID: "", Destination: "platform"},
		{ID: 7, TenantID: "b", Destination: "b1"},
	}
	t.Run("sends in progress", func(t *testing.T) {
		// Each owner gets one before any gets two, a destination without a send
		// goes before one that has some, and each destination keeps its order.
		if got, want := claimOrder(&deliveryTurns{}, due), []int64{1, 5, 6, 4, 7, 2, 3}; !reflect.DeepEqual(got, want) {
			t.Fatalf("order = %v, want %v", got, want)
		}
	})
	t.Run("last turn", func(t *testing.T) {
		// Nothing is in progress, so who had a turn last decides.
		var turns deliveryTurns
		for _, served := range []store.DueDelivery{due[5], due[3], due[0]} {
			turns.start(served)
			turns.finish(served)
		}
		if len(turns.owners.sending) != 0 || len(turns.destinations.sending) != 0 {
			t.Fatalf("sends in progress after all ended = %v, %v", turns.owners.sending, turns.destinations.sending)
		}
		if got, want := claimOrder(&turns, due), []int64{5, 6, 4, 7, 1, 2, 3}; !reflect.DeepEqual(got, want) {
			t.Fatalf("order = %v, want %v", got, want)
		}
	})
	t.Run("sends in progress before the last turn", func(t *testing.T) {
		// Unit "a" and its destination "a1" had a turn longer ago than the
		// others, but have a send in progress.
		var turns deliveryTurns
		turns.start(due[0])
		for _, served := range []store.DueDelivery{due[3], due[4], due[5]} {
			turns.start(served)
			turns.finish(served)
		}
		if got, want := claimOrder(&turns, due), []int64{5, 6, 4, 7, 1, 2, 3}; !reflect.DeepEqual(got, want) {
			t.Fatalf("order = %v, want %v", got, want)
		}
	})
	t.Run("forgets old turns", func(t *testing.T) {
		var turns deliveryTurns
		for id := range int64(3 * maxRememberedTurns) {
			delivery := store.DueDelivery{ID: id, TenantID: strconv.FormatInt(id, 10), Destination: strconv.FormatInt(id, 10)}
			turns.start(delivery)
			turns.finish(delivery)
		}
		newest := strconv.Itoa(3*maxRememberedTurns - 1)
		if owners, destinations := len(turns.owners.last), len(turns.destinations.last); owners > maxRememberedTurns || destinations > maxRememberedTurns || turns.owners.last[newest] == 0 {
			t.Fatalf("%d owners and %d destinations are remembered, and the newest with turn %d", owners, destinations, turns.owners.last[newest])
		}
	})
}

// turnFixture delivers alerts to destinations of several units. A send to a
// destination whose name starts with "silent" lasts until timeOut.
type turnFixture struct {
	t        *testing.T
	notifier *Notifier
	db       *store.Store
	started  chan string

	mu     sync.Mutex
	silent []chan struct{}
}

func newTurnFixture(t *testing.T) *turnFixture {
	t.Helper()
	notifier, db, _, _ := twoTenantNotifier(t)
	f := &turnFixture{t: t, notifier: notifier, db: db, started: make(chan string, 1024)}
	previousSend, previousPoll, previousTimeout := notificationProviderSend, notificationPollInterval, notificationProviderTimeout
	// Only timeOut ends a silent send, however slow the machine is.
	notificationPollInterval, notificationProviderTimeout = time.Millisecond, time.Hour
	notificationProviderSend = func(ctx context.Context, raw, _ string) error {
		address, _, _ := strings.Cut(raw, "?")
		name := path.Base(address)
		if !strings.HasPrefix(name, "silent") {
			f.started <- name
			return nil
		}
		timeout := make(chan struct{})
		f.mu.Lock()
		f.silent = append(f.silent, timeout)
		f.mu.Unlock()
		f.started <- name
		select {
		case <-timeout:
			return ErrNotificationProviderTimeout
		case <-ctx.Done():
			return ErrNotificationSendIndeterminate
		}
	}
	t.Cleanup(func() {
		notificationProviderSend, notificationPollInterval, notificationProviderTimeout = previousSend, previousPoll, previousTimeout
	})
	return f
}

// destination creates a destination of a unit, or of the platform for "", and
// returns its selector.
func (f *turnFixture) destination(tenantID, name string) string {
	f.t.Helper()
	ctx, rawURL := context.Background(), "generic://localhost/"+name+"?disabletls=yes"
	var created DestinationView
	var err error
	if tenantID == "" {
		created, err = f.notifier.Platform(f.db.Platform()).CreateManagedWithAudit(ctx, name, rawURL, true, addPlatformAdmin(f.t, f.db))
	} else {
		var scope store.TenantScope
		if scope, err = f.db.TenantScopeByID(ctx, tenantID); err == nil {
			created, err = f.notifier.Tenant(f.db.Tenant(scope)).createManaged(ctx, name, rawURL, true, nil)
		}
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return managedKey(created.ID, created.Revision)
}

// unit adds a business unit and returns its ID.
func (f *turnFixture) unit(number int) string {
	f.t.Helper()
	id, stamp := fmt.Sprintf("00000000-0000-4000-8000-%012d", 100+number), time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := f.db.DB.Exec(`INSERT INTO tenants(id,name,slug,created_at,updated_at) VALUES(?,?,?,?,?)`, id, fmt.Sprintf("Unit %d", number), fmt.Sprintf("unit-%d", number), stamp, stamp); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *turnFixture) queue(tenantID, destination string, count int) {
	f.t.Helper()
	for range count {
		event := model.Event{Type: "application-update-available", Message: fmt.Sprint(time.Now().UnixNano()), TenantID: tenantID, CreatedAt: time.Now().UTC()}
		if err := f.db.System().QueueEvent(context.Background(), destination, event); err != nil {
			f.t.Fatal(err)
		}
	}
}

// queueDuringPass queues alerts, and returns when the running pass has to
// look for them before it starts another send.
func (f *turnFixture) queueDuringPass(tenantID, destination string, count int) {
	f.t.Helper()
	f.queue(tenantID, destination, count)
	<-time.After(2 * notificationPollInterval)
}

// drain runs one pass until the test ends.
func (f *turnFixture) drain() {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = f.notifier.Drain(ctx) }()
	f.t.Cleanup(func() { cancel(); <-done })
}

// next returns the destination of the next send that starts.
func (f *turnFixture) next() string {
	f.t.Helper()
	select {
	case name := <-f.started:
		return name
	case <-time.After(time.Minute):
		f.t.Fatal("no send started")
		return ""
	}
}

// timeOut ends the silent sends that have started, as the provider timeout
// does.
func (f *turnFixture) timeOut() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, timeout := range f.silent {
		close(timeout)
	}
	f.silent = nil
}

// untilAllSilent returns the sends that start until a silent destination
// holds every worker again.
func (f *turnFixture) untilAllSilent() []string {
	f.t.Helper()
	var others []string
	for silent := 0; silent < notificationWorkers; {
		if name := f.next(); strings.HasPrefix(name, "silent") {
			silent++
		} else {
			others = append(others, name)
		}
	}
	return others
}

// Alerts to different destinations, of a unit, of several units, and of the
// platform, take turns: each gets the next free worker, also when it is queued
// while a pass runs and one destination does not answer.
func TestAlertsTakeTurnsWithASilentDestination(t *testing.T) {
	f := newTurnFixture(t)
	claims := recordClaims(t, f.db)
	f.queue(store.DefaultTenantID, f.destination(store.DefaultTenantID, "silent"), 200)
	second := f.destination(store.DefaultTenantID, "second")
	other, platform := f.destination(otherTenantID, "other"), f.destination("", "platform")
	f.drain()
	if got := f.untilAllSilent(); len(got) != 0 {
		t.Fatalf("sends without a due alert = %v", got)
	}

	f.queue(store.DefaultTenantID, second, 1)
	f.queue(otherTenantID, other, 1)
	f.queueDuringPass("", platform, 1)
	f.timeOut()
	f.untilAllSilent()
	// The three alerts are deliveries 201 to 203.
	if got, want := claims(), []int64{1, 2, 3, 4, 202, 203, 201, 5, 6, 7, 8}; !reflect.DeepEqual(got, want) {
		t.Fatalf("claims after one provider timeout = %v, want %v", got, want)
	}

	// A destination with a send in progress goes after one without, so the
	// silent one, whose new sends do not end, never holds every worker again.
	f.queueDuringPass(otherTenantID, other, 24)
	f.timeOut()
	for delivered, silent := 0, 0; delivered < 24; {
		if f.next() == "other" {
			delivered++
		} else if silent++; silent == notificationWorkers {
			t.Fatalf("the silent destination holds every worker after %d of 24 alerts to the other", delivered)
		}
	}
}

// With more units than workers, each unit gets its turn within three provider
// timeouts, every time.
func TestAlertsTakeTurnsWithManySilentUnits(t *testing.T) {
	f := newTurnFixture(t)
	for number := 1; number <= 6; number++ {
		unit := f.unit(number)
		f.queue(unit, f.destination(unit, fmt.Sprintf("silent-%d", number)), 10)
	}
	unit := f.unit(7)
	healthy := f.destination(unit, "healthy")
	f.drain()
	f.untilAllSilent()
	for alert := 1; alert <= 4; alert++ {
		f.queueDuringPass(unit, healthy, 1)
		timeouts := 0
		for served := false; !served; {
			if timeouts++; timeouts > 3 {
				t.Fatalf("alert %d had no turn within three provider timeouts", alert)
			}
			f.timeOut()
			served = len(f.untilAllSilent()) == 1
		}
	}
}

// recordClaims records the ID of each delivery in the order in which it is
// claimed.
func recordClaims(t *testing.T, db *store.Store) func() []int64 {
	t.Helper()
	if _, err := db.DB.Exec(`CREATE TABLE test_claims(id INTEGER PRIMARY KEY AUTOINCREMENT, delivery INTEGER);
CREATE TRIGGER test_claims AFTER UPDATE OF claim_token ON outbox WHEN NEW.claim_token<>'' BEGIN INSERT INTO test_claims(delivery) VALUES(NEW.id); END`); err != nil {
		t.Fatal(err)
	}
	return func() []int64 {
		t.Helper()
		rows, err := db.DB.Query(`SELECT delivery FROM test_claims ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var claims []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			claims = append(claims, id)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return claims
	}
}

// Alerts of one destination are sent in the order in which they were queued,
// a pass sends a limited number of them, and the next pass knows who had a
// turn last.
func TestPassesKeepOrderLimitAndTurns(t *testing.T) {
	f := newTurnFixture(t)
	claims := recordClaims(t, f.db)
	first, second := f.destination(store.DefaultTenantID, "first"), f.destination(otherTenantID, "second")
	f.queue(store.DefaultTenantID, first, notificationPassLimit+1)
	if err := f.notifier.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	var want []int64
	for id := range int64(notificationPassLimit) {
		want = append(want, id+1)
	}
	if got := claims(); !reflect.DeepEqual(got, want) {
		t.Fatalf("claims of the first pass = %v, want %v", got, want)
	}
	f.queue(otherTenantID, second, 1)
	if err := f.notifier.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, want := claims()[notificationPassLimit:], []int64{notificationPassLimit + 2, notificationPassLimit + 1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("claims of the second pass = %v, want the other unit first: %v", got, want)
	}
}

// A pass claims an alert that it returned to the outbox unsent only once, and
// one that cannot be read not at all, so neither keeps it from the others.
func TestPassTriesEachDeliveryOnce(t *testing.T) {
	f := newTurnFixture(t)
	claims := recordClaims(t, f.db)
	destination := f.destination(store.DefaultTenantID, "healthy")
	f.queue(store.DefaultTenantID, destination, 3)
	// The first alert is newer than its destination, and the payload of the
	// second is not valid.
	if _, err := f.db.DB.Exec(`UPDATE outbox SET destination=destination||'0' WHERE id=1; UPDATE outbox SET payload_json='{' WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	closed, closeWindow := context.WithCancel(context.Background())
	closeWindow()
	pass := &deliveryPass{notifier: f.notifier, tried: map[int64]bool{}}
	if delivery, _, err := pass.claim(context.Background(), closed); err != nil || delivery != nil || len(claims()) != 0 {
		t.Fatalf("claim after the window of the pass = %+v, %v", delivery, err)
	}
	if err := f.notifier.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, want := claims(), []int64{1, 2, 3}; !reflect.DeepEqual(got, want) {
		t.Fatalf("claims = %v, want each delivery once", got)
	}
	var state string
	if err := f.db.DB.QueryRow(`SELECT group_concat(id||':'||(sent_at IS NOT NULL)||':'||claim_token||':'||last_error,' ') FROM (SELECT * FROM outbox ORDER BY id)`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if want := "1:0:: 2:0::payload_invalid 3:1::"; state != want {
		t.Fatalf("deliveries after the pass = %q, want %q", state, want)
	}
}

// A pass that is canceled while it looks for a delivery reports no failure.
func TestCanceledPassReportsOnlyItsSends(t *testing.T) {
	f := newTurnFixture(t)
	f.queue(store.DefaultTenantID, f.destination(store.DefaultTenantID, "healthy"), 1)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.notifier.deliverDue(canceled, context.Background(), nil); err != nil {
		t.Fatalf("canceled pass = %v", err)
	}
	if len(f.started) != 0 {
		t.Fatal("a canceled pass started a send")
	}
}

// A pass that cannot read or claim deliveries reports it, and still waits for
// the sends that it has started.
func TestPassReportsAFailedClaim(t *testing.T) {
	// Each statement leaves the write of a delivery result working.
	for name, statement := range map[string]string{
		"read":  `ALTER TABLE job_history_purges RENAME TO missing`,
		"claim": `CREATE TRIGGER refuse BEFORE UPDATE OF claim_token ON outbox WHEN NEW.claim_token<>'' BEGIN SELECT RAISE(ABORT,'refused'); END`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newTurnFixture(t)
			silent := f.destination(store.DefaultTenantID, "silent")
			f.queue(store.DefaultTenantID, silent, 1)
			done := make(chan error, 1)
			go func() { done <- f.notifier.Drain(context.Background()) }()
			f.next()
			if _, err := f.db.DB.Exec(statement); err != nil {
				t.Fatal(err)
			}
			if name == "claim" {
				f.queue(store.DefaultTenantID, silent, 1)
			}
			f.timeOut()
			err := <-done
			if !errors.Is(err, ErrNotificationProviderTimeout) || !strings.Contains(err.Error(), map[string]string{"read": "job_history_purges", "claim": "refused"}[name]) {
				t.Fatalf("pass = %v, want the failed %s and the outcome of the send", err, name)
			}
		})
	}
}
