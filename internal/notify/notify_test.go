package notify

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
)

func TestQueueAndDeliverGenericWebhook(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	payloads := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read request body", http.StatusBadRequest)
			return
		}
		select {
		case payloads <- string(body):
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	destination := "generic://" + parsed.Host + "/edgewatch?disabletls=yes&template=json"
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	notifier, err := New(db, []string{destination})
	if err != nil {
		t.Fatal(err)
	}
	event := model.Event{Type: "changes-detected", Job: "edge_[prod]", ScanID: "scan-1", Message: "1 baseline change confirmed", CreatedAt: time.Now(), Changes: []model.Change{{Target: "example.com", Protocol: "tcp", Port: 443, Old: "open|filtered", New: "open", Severity: "critical"}}}
	if err := notifier.Queue(context.Background(), []model.Event{event}); err != nil {
		t.Fatal(err)
	}
	if err := notifier.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("received %d webhook calls", calls.Load())
	}
	payload := <-payloads
	var genericMessage struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(payload), &genericMessage); err != nil {
		t.Fatalf("decode generic webhook payload %q: %v", payload, err)
	}
	for _, expected := range []string{"1 baseline change confirmed", "Job: edge_[prod]", "open|filtered -> open"} {
		if !strings.Contains(genericMessage.Message, expected) {
			t.Errorf("generic webhook message %q does not preserve %q", genericMessage.Message, expected)
		}
	}
	due, err := db.System().DueDeliveries(context.Background(), 10)
	if err != nil || len(due) != 0 {
		t.Fatalf("delivery remains due: %#v %v", due, err)
	}
}

func TestNewContextCancelsBlockedDeploymentIDWrite(t *testing.T) {
	t.Parallel()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.DB.ExecContext(context.Background(), `PRAGMA busy_timeout=100`); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", db.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	conn, err := other.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), `ROLLBACK`) }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	urls := []string{"generic://127.0.0.1:9/context?disabletls=yes"}
	_, err = NewContext(ctx, db, urls)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("notifier startup behind a writer = %v, want context deadline", err)
	}
	var count int
	if err := db.DB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM deployment_notification_ids`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("canceled notifier startup wrote %d deployment IDs", count)
	}
	if _, err := conn.ExecContext(context.Background(), `ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	if _, err := NewContext(context.Background(), db, urls); err != nil {
		t.Fatalf("notifier initialization retry after the writer is released = %v", err)
	}
	if err := db.DB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM deployment_notification_ids`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("notifier retry created %d deployment IDs, want 1", count)
	}
}

func TestNotifierContextConstructorsRejectNilAndCanceledContexts(t *testing.T) {
	t.Parallel()
	var nilContext context.Context
	if _, err := NewContext(nilContext, nil, nil); err == nil {
		t.Fatal("NewContext with a nil context unexpectedly succeeded")
	}
	if _, err := NewWithKeyFileContext(nilContext, nil, nil, ""); err == nil {
		t.Fatal("NewWithKeyFileContext with a nil context unexpectedly succeeded")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewContext(ctx, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("NewContext with a canceled context = %v, want context.Canceled", err)
	}
	if _, err := NewWithKeyFileContext(ctx, nil, nil, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("NewWithKeyFileContext with a canceled context = %v, want context.Canceled", err)
	}
}

func TestDrainDeliversABurstInOnePass(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	destination := "generic://" + parsed.Host + "/edgewatch?disabletls=yes&template=json"
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	notifier, err := New(db, []string{destination})
	if err != nil {
		t.Fatal(err)
	}
	events := make([]model.Event, 40)
	for i := range events {
		events[i] = model.Event{Type: "burst", Job: "job", ScanID: fmt.Sprintf("scan-%d", i), Message: fmt.Sprintf("event-%d", i), CreatedAt: time.Now().UTC()}
	}
	if err := notifier.Queue(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	if err := notifier.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != int32(len(events)) {
		t.Fatalf("webhook calls = %d, want %d", calls.Load(), len(events))
	}
	due, err := db.System().DueDeliveries(context.Background(), 100)
	if err != nil || len(due) != 0 {
		t.Fatalf("deliveries remain after the pass: %#v %v", due, err)
	}
}

func TestDrainRecoversExpiredStartedChangeAlertWithoutRestart(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	destination := "generic://" + parsed.Host + "/edgewatch?disabletls=yes&template=json"
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	notifier, err := New(db, []string{destination})
	if err != nil {
		t.Fatal(err)
	}
	if err := notifier.Queue(context.Background(), []model.Event{{Type: "changes-detected", Job: "expired-attempt", ScanID: "expired-attempt-scan", Message: "retry after worker lease expiry", CreatedAt: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	if _, err := db.DB.ExecContext(context.Background(), `UPDATE outbox SET claim_token='crashed-worker',claim_until=?,attempt_started_at=?,next_at=? WHERE sent_at IS NULL`, expired, expired, expired); err != nil {
		t.Fatal(err)
	}
	if err := notifier.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("drain sent %d webhook calls after recovering the expired attempt; want one", calls.Load())
	}
	var sentAt, claim, attempt string
	if err := db.DB.QueryRowContext(context.Background(), `SELECT COALESCE(sent_at,''),claim_token,attempt_started_at FROM outbox WHERE sent_at<>''`).Scan(&sentAt, &claim, &attempt); err != nil {
		t.Fatal(err)
	}
	if sentAt == "" || claim != "" || attempt != "" {
		t.Fatalf("recovered delivery terminal row = sent %q claim %q marker %q", sentAt, claim, attempt)
	}
}

func TestQueueDestinationsForJobUsesStableSelection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	deployment := "generic://localhost/deployment?disabletls=yes&template=json"
	notifier, err := New(db, []string{deployment})
	if err != nil {
		t.Fatal(err)
	}
	var deploymentSelector string
	for _, view := range defaultDestinations(t, notifier) {
		if view.Source == "deployment" {
			deploymentSelector = view.ID
			break
		}
	}
	if deploymentSelector == "" {
		t.Fatal("deployment destination selector is empty")
	}
	managed, err := defaultNotifier(notifier).createManaged(ctx, "Operations", "generic://localhost/managed?disabletls=yes&template=json", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	all, err := defaultNotifier(notifier).QueueDestinationsForJob(ctx, config.Job{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("legacy selection returned %d destinations, want 2", len(all))
	}
	selected, err := defaultNotifier(notifier).QueueDestinationsForJob(ctx, config.Job{NotificationDestinations: []string{managed.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != 1 || selected[0] != managedKey(managed.ID, managed.Revision) {
		t.Fatalf("managed selection = %#v, want current managed revision", selected)
	}
	selected, err = defaultNotifier(notifier).QueueDestinationsForJob(ctx, config.Job{NotificationDestinations: []string{deploymentSelector}})
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != 1 || selected[0] != strings.TrimPrefix(deploymentSelector, "file:") {
		t.Fatalf("deployment selection = %#v, want opaque file key", selected)
	}
	none, err := defaultNotifier(notifier).QueueDestinationsForJob(ctx, config.Job{NotificationDestinations: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(none) != 0 {
		t.Fatalf("explicit empty selection returned %#v", none)
	}
	if err := defaultNotifier(notifier).ValidateDestinationSelection(ctx, []string{managed.ID, deploymentSelector}); err != nil {
		t.Fatalf("valid selection rejected: %v", err)
	}
	if err := defaultNotifier(notifier).ValidateDestinationSelection(ctx, []string{"file:" + hashURL(deployment)}); err != nil {
		t.Fatalf("legacy valid selection rejected: %v", err)
	}
	if err := defaultNotifier(notifier).ValidateDestinationSelection(ctx, []string{"managed:missing"}); err == nil {
		t.Fatal("unknown destination selection accepted")
	}
}

func TestCreateManagedDoesNotOptInExistingLegacyJobs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	deployment := "generic://localhost/deployment?disabletls=yes&template=json"
	legacyJob := config.NormalizeJob(config.Job{
		Name:     "legacy-job",
		Schedule: "0 * * * *",
		Timezone: "UTC",
		Targets:  []string{"127.0.0.1"},
		TCP:      &config.Protocol{Ports: "1", Mode: "connect"},
		Timeout:  config.Duration(time.Minute),
		Timing:   "balanced",
	})
	createdJob, err := db.Tenant(store.DefaultTenantScope()).CreateJob(ctx, legacyJob)
	if err != nil {
		t.Fatal(err)
	}
	if createdJob.Job.NotificationDestinations != nil {
		t.Fatalf("fixture unexpectedly has a saved selection: %#v", createdJob.Job.NotificationDestinations)
	}

	notifier, err := New(db, []string{deployment})
	if err != nil {
		t.Fatal(err)
	}
	var deploymentSelector string
	for _, view := range defaultDestinations(t, notifier) {
		if view.Source == "deployment" {
			deploymentSelector = view.ID
			break
		}
	}
	if deploymentSelector == "" {
		t.Fatal("deployment destination selector is empty")
	}
	created, err := defaultNotifier(notifier).createManaged(ctx, "Operations", "generic://localhost/managed?disabletls=yes&template=json", true, nil)
	if err != nil {
		t.Fatal(err)
	}

	stored, err := db.Tenant(store.DefaultTenantScope()).GetJob(ctx, createdJob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Revision != createdJob.Revision+1 {
		t.Fatalf("legacy job revision = %d, want %d", stored.Revision, createdJob.Revision+1)
	}
	if stored.Job.NotificationDestinations == nil || len(stored.Job.NotificationDestinations) != 1 {
		t.Fatalf("legacy job selection = %#v, want the pre-existing deployment destination", stored.Job.NotificationDestinations)
	}
	if stored.Job.NotificationDestinations[0] != deploymentSelector {
		t.Fatalf("legacy job selection = %#v, want opaque file destination", stored.Job.NotificationDestinations)
	}
	if stored.Job.NotificationDestinations[0] == created.ID {
		t.Fatalf("new managed destination was added to legacy job selection: %#v", stored.Job.NotificationDestinations)
	}
	keys, err := defaultNotifier(notifier).QueueDestinationsForJob(ctx, stored.Job)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0] != strings.TrimPrefix(deploymentSelector, "file:") {
		t.Fatalf("legacy job queued destinations = %#v, want only the pre-existing deployment destination", keys)
	}
}

func TestQueueDestinationsForJobTracksManagedRevision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	notifier, err := New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	created, err := defaultNotifier(notifier).createManaged(ctx, "Operations", "generic://localhost/first?disabletls=yes&template=json", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	updatedURL := "generic://localhost/second?disabletls=yes&template=json"
	if _, err := defaultNotifier(notifier).updateManaged(ctx, created.ID, created.Revision, created.Name, &updatedURL, nil, nil); err != nil {
		t.Fatal(err)
	}
	keys, err := defaultNotifier(notifier).QueueDestinationsForJob(ctx, config.Job{NotificationDestinations: []string{created.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0] != managedKey(created.ID, created.Revision+1) {
		t.Fatalf("revision-aware selection = %#v", keys)
	}
}

func TestConcurrentDrainsDoNotDuplicateDelivery(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		once.Do(func() { close(entered) })
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	destination := "generic://" + parsed.Host + "/edgewatch?disabletls=yes&template=json"
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	notifier, err := New(db, []string{destination})
	if err != nil {
		t.Fatal(err)
	}
	if err := notifier.Queue(context.Background(), []model.Event{{Type: "concurrent", Job: "job", CreatedAt: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	firstDone := make(chan error, 1)
	go func() { firstDone <- notifier.Drain(context.Background()) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("first drain did not reach webhook")
	}
	secondDone := make(chan error, 1)
	go func() { secondDone <- notifier.Drain(context.Background()) }()
	select {
	case err := <-secondDone:
		t.Fatalf("second drain completed while first delivery was in flight: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("webhook calls = %d, want one", calls.Load())
	}
}

func TestLockedManagedDeliveryIsDeferredWithoutAttempts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "edgewatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	keyPath := filepath.Join(dir, "notification.key")
	creator, err := New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	created, err := defaultNotifier(creator).createManaged(ctx, "Locked", "generic://localhost/locked?disabletls=yes&template=json", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.System().QueueEvent(ctx, managedKey(created.ID, created.Revision), model.Event{Type: "locked", Job: "job", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	locked, err := NewWithKeyFile(db, nil, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := locked.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	var attempts int
	if err := db.DB.QueryRowContext(ctx, `SELECT attempts FROM outbox WHERE destination=?`, managedKey(created.ID, created.Revision)).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 {
		t.Fatalf("locked delivery attempts = %d, want 0", attempts)
	}
}

func TestLockedDestinationDoesNotStarveHealthyDelivery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "edgewatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	keyPath := filepath.Join(dir, "notification.key")
	creator, err := New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	created, err := defaultNotifier(creator).createManaged(ctx, "Locked", "generic://localhost/locked?disabletls=yes&template=json", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	healthy := "generic://" + parsed.Host + "/healthy?disabletls=yes&template=json"
	managedDestination := managedKey(created.ID, created.Revision)
	for i := 0; i < 10; i++ {
		if err := db.System().QueueEvent(ctx, managedDestination, model.Event{Type: "locked", Job: "job", ScanID: fmt.Sprintf("locked-%d", i), CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.System().QueueEvent(ctx, hashURL(healthy), model.Event{Type: "healthy", Job: "job", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	locked, err := NewWithKeyFile(db, []string{healthy}, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := locked.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("healthy destination calls = %d, want 1", calls.Load())
	}
	var pendingLocked, liveClaims int
	if err := db.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE destination=? AND attempts=0`, managedDestination).Scan(&pendingLocked); err != nil {
		t.Fatal(err)
	}
	if pendingLocked != 10 {
		t.Fatalf("locked rows changed during healthy drain: %d", pendingLocked)
	}
	var agedLocked int
	if err := db.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE destination=? AND deferrals=1 AND last_error=?`, managedDestination, "destination_locked").Scan(&agedLocked); err != nil {
		t.Fatal(err)
	}
	if agedLocked != 10 {
		t.Fatalf("locked rows were not durably aged: %d", agedLocked)
	}
	if err := db.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE claim_token<>''`).Scan(&liveClaims); err != nil {
		t.Fatal(err)
	}
	if liveClaims != 0 {
		t.Fatalf("locked rows retained live claims: %d", liveClaims)
	}
}

// A pass that is canceled ends its sends, and leaves the deliveries that did
// not get a worker unclaimed.
func TestCanceledPassLeavesTheOtherDeliveriesUnclaimed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	notifier, err := New(db, []string{"generic://127.0.0.1:9/hook?disabletls=yes"})
	if err != nil {
		t.Fatal(err)
	}
	events := make([]model.Event, 2*notificationWorkers)
	for i := range events {
		events[i] = model.Event{Type: "cancel", Job: "job", ScanID: fmt.Sprintf("scan-%d", i), CreatedAt: time.Now().UTC()}
	}
	if err := notifier.Queue(ctx, events); err != nil {
		t.Fatal(err)
	}
	var sending atomic.Int32
	previous := notificationProviderSend
	t.Cleanup(func() { notificationProviderSend = previous })
	notificationProviderSend = func(context.Context, string, string) error {
		if sending.Add(1) == notificationWorkers {
			cancel()
		}
		<-ctx.Done()
		return ErrNotificationSendIndeterminate
	}
	if err := notifier.Drain(ctx); !errors.Is(err, ErrNotificationSendIndeterminate) {
		t.Fatalf("canceled pass = %v, want its unknown sends", err)
	}
	var started, untouched, claimed int
	if err := db.DB.QueryRow(`SELECT COALESCE(SUM(deferrals=1),0),COALESCE(SUM(deferrals=0 AND attempts=0 AND last_error=''),0),COALESCE(SUM(claim_token<>''),0) FROM outbox WHERE sent_at IS NULL`).Scan(&started, &untouched, &claimed); err != nil {
		t.Fatal(err)
	}
	if started != notificationWorkers || untouched != notificationWorkers || claimed != 0 {
		t.Fatalf("after a canceled pass %d deliveries were deferred, %d untouched, and %d still claimed; want %d, %d, and none", started, untouched, claimed, notificationWorkers, notificationWorkers)
	}
}

func TestCanceledDeliveryReleasesClaimWithoutBudget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	notifier, err := New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.System().QueueEvent(ctx, "destination", model.Event{Type: "cancel-one", Job: "job", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	due, err := db.System().ClaimDueDeliveries(ctx, 1, "owner")
	if err != nil || len(due) != 1 {
		t.Fatalf("claimed delivery = %#v, error = %v", due, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := notifier.deliverOne(canceled, due[0], nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled delivery error = %v, want context cancellation", err)
	}
	var attempts, deferrals, claims int
	if err := db.DB.QueryRowContext(ctx, `SELECT attempts,deferrals,CASE WHEN claim_token<>'' THEN 1 ELSE 0 END FROM outbox WHERE id=?`, due[0].ID).Scan(&attempts, &deferrals, &claims); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 || deferrals != 0 || claims != 0 {
		t.Fatalf("canceled delivery consumed state: attempts=%d deferrals=%d claims=%d", attempts, deferrals, claims)
	}
}

func TestInvalidURLDoesNotLeakSecret(t *testing.T) {
	t.Parallel()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = New(db, []string{"unknown://super-secret@example.invalid/path"})
	if err == nil {
		t.Fatal("invalid URL accepted")
	}
	if strings.Contains(err.Error(), "super-secret") || strings.Contains(err.Error(), hashURL("unknown://super-secret@example.invalid/path")[:8]) {
		t.Fatalf("secret or URL digest leaked in error: %v", err)
	}
	if !strings.Contains(err.Error(), "configured notification URL 1 of 1") {
		t.Fatalf("the error does not name the URL's position: %v", err)
	}
}

func TestSafeSendRedactsProviderErrors(t *testing.T) {
	t.Parallel()
	rawURL := "unknown://secret-token@example.invalid/path"
	err := safeSend(rawURL, "test")
	if err == nil {
		t.Fatal("invalid destination unexpectedly sent")
	}
	if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), rawURL) {
		t.Fatalf("provider error leaked destination: %v", err)
	}
	// The error keeps only its category and class: no digest of the URL,
	// which would let a reader confirm a guessed URL.
	if digest := hashURL(rawURL); strings.Contains(err.Error(), digest[:8]) {
		t.Fatalf("redacted error holds a digest of the destination URL: %v", err)
	}
	var failure *store.DeliveryFailure
	if !errors.As(err, &failure) || !errors.Is(err, store.ErrDeliveryProvider) || failure.Class != store.DeliveryClassProvider {
		t.Fatalf("redacted error = %#v, want a provider failure of class provider", err)
	}
}

func TestSafeSendRedactsProviderPanics(t *testing.T) {
	oldSend := notificationProviderSend
	notificationProviderSend = func(context.Context, string, string) error { panic("provider URL leaked") }
	defer func() { notificationProviderSend = oldSend }()

	rawURL := "generic://secret-token@example.invalid/path"
	err := safeSend(rawURL, "test")
	if !errors.Is(err, store.ErrDeliveryProviderPanic) {
		t.Fatalf("panic error = %v, want provider panic", err)
	}
	if strings.Contains(err.Error(), rawURL) || strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), hashURL(rawURL)[:8]) {
		t.Fatalf("provider panic was not safely redacted: %v", err)
	}
}

func TestSafeSendContextWaitsForInFlightSendAfterCancellation(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	destination := "generic://" + parsed.Host + "/edgewatch?disabletls=yes&template=json"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- safeSendContext(ctx, destination, "test") }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("notification send did not reach the provider")
	}
	cancel()
	// A canceled caller must not immediately requeue an in-flight request: the
	// provider may already have accepted it. Let the handler finish and verify
	// the definitive result is observed.
	close(release)
	select {
	case err := <-done:
		if errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled in-flight send returned context cancellation: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("in-flight notification send did not settle")
	}
}

func TestSafeSendContextBoundsProviderThatIgnoresCancellation(t *testing.T) {
	oldTimeout, oldMargin := notificationProviderTimeout, notificationProcessMargin
	oldSend := notificationProviderSend
	notificationProviderTimeout, notificationProcessMargin = 10*time.Millisecond, 10*time.Millisecond
	entered := make(chan struct{})
	release := make(chan struct{})
	notificationProviderSend = func(context.Context, string, string) error {
		close(entered)
		<-release
		return nil
	}
	defer func() {
		notificationProviderTimeout, notificationProcessMargin = oldTimeout, oldMargin
		notificationProviderSend = oldSend
		close(release)
	}()

	done := make(chan error, 1)
	go func() { done <- safeSendContext(context.Background(), "generic://ignored", "test") }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("provider was not invoked")
	}
	select {
	case err := <-done:
		// The bound reports a provider timeout, which is also
		// indeterminate: the provider may have accepted the message.
		if !errors.Is(err, ErrNotificationSendIndeterminate) || !errors.Is(err, ErrNotificationProviderTimeout) {
			t.Fatalf("bounded provider error = %v, want an indeterminate provider timeout", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("provider timeout did not return")
	}
}

func TestManagedNotificationCRUDEncryptsAndCancelsOldDeliveries(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "edgewatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	keyPath := filepath.Join(dir, "notification.key")
	notifier, err := New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	firstURL := "generic://localhost/first?disabletls=yes&template=json"
	secondURL := "generic://localhost/second?disabletls=yes&template=json"
	created, err := defaultNotifier(notifier).createManaged(ctx, "Operations", firstURL, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Revision != 1 || created.Locked || created.ReadOnly || created.Source != "web" {
		t.Fatalf("unexpected managed destination: %#v", created)
	}
	viewJSON, _ := json.Marshal(created)
	if strings.Contains(string(viewJSON), firstURL) || strings.Contains(string(viewJSON), `"url"`) {
		t.Fatalf("destination view exposed a URL: %s", viewJSON)
	}
	record, err := db.Tenant(store.DefaultTenantScope()).GetManagedNotification(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(record.Ciphertext), firstURL) {
		t.Fatal("notification URL was stored in plaintext")
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key permissions = %o, want 600", info.Mode().Perm())
	}
	if err := db.System().QueueEvent(ctx, managedKey(created.ID, created.Revision), model.Event{Type: "test", Job: "ops", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	updated, err := defaultNotifier(notifier).updateManaged(ctx, created.ID, created.Revision, "Operations", &secondURL, boolPtr(true), nil)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Revision != 2 || updated.Provider != "generic" || updated.Locked {
		t.Fatalf("unexpected updated destination: %#v", updated)
	}
	if _, err := defaultNotifier(notifier).updateManaged(ctx, created.ID, created.Revision, "stale", nil, nil, nil); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale update error = %v, want conflict", err)
	}
	var pending int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM outbox WHERE destination LIKE ?`, "managed:"+created.ID+":%").Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("pending deliveries for old revision = %d", pending)
	}
	restarted, err := NewWithKeyFile(db, nil, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if views := defaultDestinations(t, restarted); len(views) != 1 || views[0].Locked || views[0].Provider != "generic" {
		t.Fatalf("managed destination did not survive reload: %#v", views)
	}
	if err := defaultDelete(ctx, restarted, created.ID, updated.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Tenant(store.DefaultTenantScope()).GetManagedNotification(ctx, created.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted destination lookup = %v", err)
	}
}

func TestManagedNotificationLocksWhenKeyIsUnavailable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	keyPath := filepath.Join(t.TempDir(), "notification.key")
	if _, err := createKey(keyPath); err != nil {
		t.Fatal(err)
	}
	creator, err := NewWithKeyFile(db, nil, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	created, err := defaultNotifier(creator).createManaged(ctx, "Locked", "generic://localhost/locked?disabletls=yes&template=json", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	fileURL := "generic://localhost/deployment?disabletls=yes&template=json"
	locked, err := NewWithKeyFile(db, []string{fileURL}, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	views := defaultDestinations(t, locked)
	if len(views) != 2 {
		t.Fatalf("unexpected destination count: %#v", views)
	}
	var managedView DestinationView
	for _, view := range views {
		if view.Source == "web" {
			managedView = view
		}
	}
	if managedView.ID == "" || !managedView.Locked || managedView.ErrorCode != "key_unavailable" {
		t.Fatalf("unexpected locked view: %#v", views)
	}
	if defaultActiveCount(t, locked) != 1 {
		t.Fatalf("active destination count = %d, want deployment destination only", defaultActiveCount(t, locked))
	}
	var deploymentSelector string
	for _, view := range views {
		if view.Source == "deployment" {
			deploymentSelector = strings.TrimPrefix(view.ID, "file:")
			break
		}
	}
	if deploymentSelector == "" {
		t.Fatal("deployment destination selector is empty")
	}
	if err := locked.Queue(ctx, []model.Event{{Type: "test", Job: "ops", CreatedAt: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	var queued int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM outbox WHERE destination=?`, deploymentSelector).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if queued != 1 {
		t.Fatalf("deployment notification was not queued while managed key was locked: %d", queued)
	}
	var managedQueued int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM outbox WHERE destination=?`, managedKey(created.ID, created.Revision)).Scan(&managedQueued); err != nil {
		t.Fatal(err)
	}
	if managedQueued != 1 {
		t.Fatalf("managed notification was dropped while key was locked: %d", managedQueued)
	}
	if err := defaultNotifier(locked).TestDestination(context.Background(), created.ID); !errors.Is(err, ErrManagedNotificationLocked) {
		t.Fatalf("locked test error = %v", err)
	}
	if _, err := defaultNotifier(locked).updateManaged(ctx, created.ID, created.Revision, "Locked renamed", nil, boolPtr(true), nil); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("enabling without key error = %v", err)
	}
	if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing key was silently regenerated: %v", err)
	}
	if updated, err := defaultNotifier(locked).updateManaged(ctx, created.ID, created.Revision, "Locked renamed", nil, boolPtr(false), nil); err != nil || !updated.Locked {
		t.Fatalf("disabling locked destination: %#v %v", updated, err)
	}
}

func boolPtr(value bool) *bool { return &value }

func TestManagedNotificationWrongKeyIsReportedAsDecryptFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	keyPath := filepath.Join(t.TempDir(), "notification.key")
	if _, err := createKey(keyPath); err != nil {
		t.Fatal(err)
	}
	creator, err := NewWithKeyFile(db, nil, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultNotifier(creator).createManaged(ctx, "Wrong key", "generic://localhost/wrong?disabletls=yes&template=json", true, nil); err != nil {
		t.Fatal(err)
	}
	wrong := make([]byte, notificationKeySize)
	if _, err := rand.Read(wrong); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, wrong, 0o600); err != nil {
		t.Fatal(err)
	}
	locked, err := NewWithKeyFile(db, nil, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	status := defaultStatus(t, locked)
	if status.KeyState != "decrypt_failed" || status.Locked != 1 {
		t.Fatalf("wrong key status = %#v", status)
	}
}

func TestNotifierDoesNotReplaceInvalidKeyWhenManagedDestinationsExist(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	keyPath := filepath.Join(t.TempDir(), "notification.key")
	creator, err := newWithKeyFile(db, nil, keyPath, true)
	if err != nil {
		t.Fatal(err)
	}
	created, err := defaultNotifier(creator).createManaged(ctx, "Protected", "generic://localhost/protected?disabletls=yes&template=json", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	locked, err := newWithKeyFile(db, nil, keyPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if status := defaultStatus(t, locked); status.KeyState != "key_invalid" || status.Locked != 1 {
		t.Fatalf("invalid-key status = %#v", status)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := locked.ensureKey(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("invalid-key store lookup error = %v, want context.Canceled", err)
	}
	if _, err := defaultNotifier(locked).updateManaged(ctx, created.ID, created.Revision, "Protected", nil, boolPtr(true), nil); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("update with invalid key error = %v, want ErrKeyInvalid", err)
	}
	if _, err := defaultNotifier(locked).createManaged(ctx, "Another", "generic://localhost/another?disabletls=yes&template=json", true, nil); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("create with invalid key error = %v, want ErrKeyInvalid", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("invalid key was replaced with %d bytes", info.Size())
	}
}

func TestExplicitKeyPathIsNotGenerated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	keyPath := filepath.Join(t.TempDir(), "external-notification.key")
	notifier, err := NewWithKeyFile(db, nil, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultNotifier(notifier).createManaged(ctx, "External", "generic://localhost/external?disabletls=yes&template=json", true, nil); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("missing external key error = %v, want ErrKeyUnavailable", err)
	}
	if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("external key path was generated: %v", err)
	}
}

func TestNotificationKeyRejectsUnsafePermissions(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "notification.key")
	if err := os.WriteFile(path, make([]byte, notificationKeySize), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKey(path); !errors.Is(err, ErrKeyPermissions) {
		t.Fatalf("unsafe key error = %v", err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKey(path); !errors.Is(err, ErrKeyPermissions) {
		t.Fatalf("executable key error = %v", err)
	}
}
