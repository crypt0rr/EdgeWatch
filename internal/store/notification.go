package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/google/uuid"
)

// ManagedNotification is the durable metadata and ciphertext for a
// web-managed Shoutrrr destination. The store deliberately has no knowledge
// of the encryption format; that boundary belongs to the notify package.
type ManagedNotification struct {
	ID string
	// TenantID is the tenant that owns the destination, or "" for a
	// platform destination.
	TenantID   string
	Name       string
	Provider   string
	Ciphertext []byte
	Nonce      []byte
	Enabled    bool
	Revision   int64
	// CredentialRevision is the revision at which the credentials last
	// changed. A metadata-only edit advances Revision but not this, so an
	// alert queued under an earlier revision may still be delivered only
	// while that revision is not older than CredentialRevision.
	CredentialRevision int64
	CreatedAt          time.Time
	UpdatedAt          time.Time
	// ConfigImported reports a destination that the daemon imported from
	// config.yaml and whose credentials have not changed since: the host
	// operator configured its URL.
	ConfigImported bool
}

// managedNotificationColumns are the columns that scanManagedNotification
// reads, in order, from an unaliased managed_notifications. An import keeps
// the destination's ID in deployment_notification_ids and creates it at
// credential revision 1, which any credential change advances.
const managedNotificationColumns = `id,name,provider,ciphertext,nonce,enabled,revision,credential_revision,created_at,updated_at,
 (credential_revision=1 AND EXISTS (SELECT 1 FROM deployment_notification_ids AS imported WHERE imported.managed_notification_id=managed_notifications.id AND imported.imported_at<>''))`

// ownedDestinationSQL limits a statement on the outbox to the deliveries of a
// destination that the tenant owns. It takes two arguments, the destination
// ID and the tenant ID. Each write that uses it has already found the
// destination in the tenant in the same transaction; the predicate keeps the
// tenant check in the statement that changes the deliveries.
const ownedDestinationSQL = ` AND EXISTS (SELECT 1 FROM managed_notifications AS owner WHERE owner.id=? AND owner.tenant_id=?)`

func scanManagedNotification(scanner interface{ Scan(...any) error }, tail ...any) (ManagedNotification, error) {
	var destination ManagedNotification
	var enabled, imported int
	var created, updated string
	columns := append([]any{&destination.ID, &destination.Name, &destination.Provider, &destination.Ciphertext, &destination.Nonce, &enabled, &destination.Revision, &destination.CredentialRevision, &created, &updated, &imported}, tail...)
	if err := scanner.Scan(columns...); err != nil {
		return destination, err
	}
	destination.Enabled = enabled != 0
	destination.ConfigImported = imported != 0
	destination.CreatedAt = scanTime(created)
	destination.UpdatedAt = scanTime(updated)
	return destination, nil
}

// ListManagedNotifications returns the tenant's destinations, ordered by
// name. Another tenant's destinations and the platform's are never listed.
func (ts *TenantStore) ListManagedNotifications(ctx context.Context) ([]ManagedNotification, error) {
	if err := ts.ready(); err != nil {
		return nil, err
	}
	rows, err := ts.store.reader().QueryContext(ctx, `SELECT `+managedNotificationColumns+` FROM managed_notifications WHERE tenant_id=? ORDER BY name`, ts.scope.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ManagedNotification
	for rows.Next() {
		destination, scanErr := scanManagedNotification(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		destination.TenantID = ts.scope.id
		out = append(out, destination)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListManagedNotifications returns the destinations of every tenant and of
// the platform, ordered by name, each with its owner in TenantID. The
// notifier decrypts them all, because its delivery worker delivers the
// alerts of every tenant, and it checks that the encryption key opens every
// destination before it creates or imports with a key.
func (ss *SystemStore) ListManagedNotifications(ctx context.Context) ([]ManagedNotification, error) {
	rows, err := ss.store.reader().QueryContext(ctx, `SELECT `+managedNotificationColumns+`,COALESCE(tenant_id,'') FROM managed_notifications ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ManagedNotification
	for rows.Next() {
		var tenantID string
		destination, scanErr := scanManagedNotification(rows, &tenantID)
		if scanErr != nil {
			return nil, scanErr
		}
		destination.TenantID = tenantID
		out = append(out, destination)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// SealedManagedNotifications returns the ID, the encrypted URL, and the
// enabled flag of every web-managed destination of every tenant and of the
// platform, paused or not, for a check of the notification key against a
// backup. It reads only columns that every schema since managed destinations
// has, so a backup of an older release can be checked; a database from before
// them has none.
func (ss *SystemStore) SealedManagedNotifications(ctx context.Context) ([]ManagedNotification, error) {
	reader := ss.store.reader()
	if exists, err := readerTableExists(ctx, reader, "managed_notifications"); err != nil || !exists {
		return nil, err
	}
	rows, err := reader.QueryContext(ctx, `SELECT id,nonce,ciphertext,enabled FROM managed_notifications ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ManagedNotification
	for rows.Next() {
		var destination ManagedNotification
		var enabled int
		if err := rows.Scan(&destination.ID, &destination.Nonce, &destination.Ciphertext, &enabled); err != nil {
			return nil, err
		}
		destination.Enabled = enabled != 0
		out = append(out, destination)
	}
	return out, rows.Err()
}

// readerTableExists reports whether the database has the table.
func readerTableExists(ctx context.Context, reader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, table string) (bool, error) {
	var count int
	if err := reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil {
		return false, fmt.Errorf("inspect %s table: %w", table, err)
	}
	return count > 0, nil
}

// GetManagedNotification returns one managed destination, regardless of
// whether it belongs to a tenant or the platform. It is intended for the
// delivery worker, which must revalidate the exact destination before send
// without loading and decrypting every tenant's credentials.
func (ss *SystemStore) GetManagedNotification(ctx context.Context, id string) (ManagedNotification, error) {
	var tenantID string
	destination, err := scanManagedNotification(ss.store.reader().QueryRowContext(ctx, `SELECT `+managedNotificationColumns+`,COALESCE(tenant_id,'') FROM managed_notifications WHERE id=?`, id), &tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		return ManagedNotification{}, fmt.Errorf("%w: notification %s", ErrNotFound, id)
	}
	if err != nil {
		return ManagedNotification{}, err
	}
	destination.TenantID = tenantID
	return destination, nil
}

// GetManagedNotification returns one of the tenant's destinations. A
// destination of another tenant or of the platform is ErrNotFound, exactly as
// an unknown ID.
func (ts *TenantStore) GetManagedNotification(ctx context.Context, id string) (ManagedNotification, error) {
	if err := ts.ready(); err != nil {
		return ManagedNotification{}, err
	}
	destination, err := scanManagedNotification(ts.store.reader().QueryRowContext(ctx, `SELECT `+managedNotificationColumns+` FROM managed_notifications WHERE id=? AND tenant_id=?`, id, ts.scope.id))
	if errors.Is(err, sql.ErrNoRows) {
		return ManagedNotification{}, fmt.Errorf("%w: notification %s", ErrNotFound, id)
	}
	if err != nil {
		return ManagedNotification{}, err
	}
	destination.TenantID = ts.scope.id
	return destination, nil
}

// OwnsDeploymentNotifications reports whether the tenant owns the
// notification URLs that config.yaml lists and the daemon has not imported.
// Those URLs were the installation's destinations before tenants existed,
// and the import moves them into the default tenant, so they are delivered
// as the default tenant's destinations: only that tenant sees, selects,
// tests and counts them.
func (ts *TenantStore) OwnsDeploymentNotifications(_ context.Context) (bool, error) {
	if err := ts.ready(); err != nil {
		return false, err
	}
	return ts.scope.id == DefaultTenantID, nil
}

// CreateManagedNotification creates a destination in the tenant. Names are
// unique within a tenant, so another tenant may use the same name.
func (ts *TenantStore) CreateManagedNotification(ctx context.Context, id, name, provider string, ciphertext, nonce []byte, enabled bool) (ManagedNotification, error) {
	return ts.createManagedNotificationWithAuditsAndSelection(ctx, id, name, provider, ciphertext, nonce, enabled, nil, nil)
}

// CreateManagedNotificationWithAudit commits a new encrypted destination of
// the tenant and its audit record together. The URL ciphertext is never
// included in the audit detail; callers provide only a redacted action
// description.
func (ts *TenantStore) CreateManagedNotificationWithAudit(ctx context.Context, id, name, provider string, ciphertext, nonce []byte, enabled bool, audit AuditEntry) (ManagedNotification, error) {
	return ts.createManagedNotificationWithAuditsAndSelection(ctx, id, name, provider, ciphertext, nonce, enabled, nil, []AuditEntry{audit})
}

// CreateManagedNotificationWithLegacySelection creates a destination in the
// tenant and freezes the tenant's jobs that still use the pre-routing global
// fallback in the same transaction. The selection must describe the
// tenant's destinations that existed before the new destination; this keeps
// the new endpoint opt-in for existing jobs. Other tenants' jobs are never
// changed.
func (ts *TenantStore) CreateManagedNotificationWithLegacySelection(ctx context.Context, id, name, provider string, ciphertext, nonce []byte, enabled bool, selection []string) (ManagedNotification, error) {
	return ts.createManagedNotificationWithAuditsAndSelection(ctx, id, name, provider, ciphertext, nonce, enabled, cloneNotificationSelection(selection), nil)
}

// CreateManagedNotificationWithLegacySelectionAndAudit is the audited variant
// of TenantStore.CreateManagedNotificationWithLegacySelection.
func (ts *TenantStore) CreateManagedNotificationWithLegacySelectionAndAudit(ctx context.Context, id, name, provider string, ciphertext, nonce []byte, enabled bool, selection []string, audit AuditEntry) (ManagedNotification, error) {
	return ts.createManagedNotificationWithAuditsAndSelection(ctx, id, name, provider, ciphertext, nonce, enabled, cloneNotificationSelection(selection), []AuditEntry{audit})
}

func (ts *TenantStore) createManagedNotificationWithAuditsAndSelection(ctx context.Context, id, name, provider string, ciphertext, nonce []byte, enabled bool, selection []string, audits []AuditEntry) (ManagedNotification, error) {
	if err := ts.ready(); err != nil {
		return ManagedNotification{}, err
	}
	if name == "" {
		return ManagedNotification{}, errors.New("notification name is required")
	}
	if len(ciphertext) == 0 || len(nonce) == 0 {
		return ManagedNotification{}, errors.New("notification ciphertext is required")
	}
	if id == "" {
		id = uuid.NewString()
	}
	now := time.Now().UTC()
	tx, err := ts.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return ManagedNotification{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO managed_notifications(id,tenant_id,name,provider,ciphertext,nonce,enabled,revision,credential_revision,created_at,updated_at) VALUES(?,?,?,?,?,?,?,1,1,?,?)`, id, ts.scope.id, name, provider, ciphertext, nonce, boolInt(enabled), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
		return ManagedNotification{}, err
	}
	if selection != nil {
		// A job that cannot be read could follow the new destination once it is
		// repaired, so the destination is not added while there is one.
		if _, err := materializeLegacyNotificationSelectionsTx(ctx, tx, ts.scope.id, selection, false); err != nil {
			return ManagedNotification{}, err
		}
	}
	if err := ts.insertAuditEntries(ctx, tx, audits, now); err != nil {
		return ManagedNotification{}, err
	}
	if err := tx.Commit(); err != nil {
		return ManagedNotification{}, err
	}
	return ManagedNotification{ID: id, TenantID: ts.scope.id, Name: name, Provider: provider, Ciphertext: append([]byte(nil), ciphertext...), Nonce: append([]byte(nil), nonce...), Enabled: enabled, Revision: 1, CredentialRevision: 1, CreatedAt: now, UpdatedAt: now}, nil
}

// MaterializeLegacyNotificationSelections freezes every job of the tenant
// whose routing is still nil to the supplied destination set, which names
// the tenant's destinations. A nil slice means that no destinations existed,
// so it is deliberately converted to a non-nil empty selection. The
// operation appends a job revision for each changed job without changing its
// effective scope: when normalization canonicalizes a legacy port spelling,
// the stored baseline and cycle scope hashes move from the legacy alias to
// the canonical hash in the same transaction. Other tenants' jobs are never
// changed. A job whose stored definition cannot be decoded is left as it is,
// so that one damaged row does not keep the daemon from starting.
func (ts *TenantStore) MaterializeLegacyNotificationSelections(ctx context.Context, selection []string) (int, error) {
	if err := ts.ready(); err != nil {
		return 0, err
	}
	selection = cloneNotificationSelection(selection)
	tx, err := beginWriteTx(ctx, ts.store.DB)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	count, err := materializeLegacyNotificationSelectionsTx(ctx, tx, ts.scope.id, selection, true)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

type legacyNotificationJob struct {
	id       string
	job      config.Job
	revision int64
}

// materializeLegacyNotificationSelectionsTx freezes the nil selection of the
// jobs of one tenant. skipUnreadable leaves out a job whose stored definition
// cannot be decoded, which is an error otherwise.
func materializeLegacyNotificationSelectionsTx(ctx context.Context, tx *sql.Tx, tenantID string, selection []string, skipUnreadable bool) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,definition_json,revision FROM jobs WHERE tenant_id=? ORDER BY id`, tenantID)
	if err != nil {
		return 0, err
	}
	var legacy []legacyNotificationJob
	for rows.Next() {
		var item legacyNotificationJob
		var raw []byte
		if err := rows.Scan(&item.id, &raw, &item.revision); err != nil {
			rows.Close()
			return 0, err
		}
		job, err := unmarshalJob(raw)
		if err != nil {
			if skipUnreadable {
				continue
			}
			rows.Close()
			return 0, JobDecodeError{ID: item.id, Err: err}
		}
		if job.NotificationDestinations != nil {
			continue
		}
		item.job = job
		legacy = append(legacy, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}

	now := time.Now().UTC()
	for _, item := range legacy {
		// The rewrite stores canonical port expressions, which removes the
		// legacy scope hash alias. Move matching baseline and cycle hashes to
		// the canonical hash first, as an equivalent job edit does.
		if err := migrateLegacyScopeHashTx(ctx, tx, item.id, item.job.LegacySecurityHash(), item.job.SecurityHash()); err != nil {
			return 0, err
		}
		item.job.NotificationDestinations = cloneNotificationSelection(selection)
		item.job = config.NormalizeJob(item.job)
		raw, err := marshalJob(item.job)
		if err != nil {
			return 0, err
		}
		next := item.revision + 1
		result, err := tx.ExecContext(ctx, `UPDATE jobs SET definition_json=?,revision=?,updated_at=? WHERE id=? AND revision=? AND tenant_id=?`, raw, next, now.Format(time.RFC3339Nano), item.id, item.revision, tenantID)
		if err != nil {
			return 0, err
		}
		if affected, _ := result.RowsAffected(); affected != 1 {
			return 0, ErrConflict
		}
		if err := appendJobRevisionTx(ctx, tx, item.id, next, raw, item.job.SecurityHash(), now); err != nil {
			return 0, err
		}
	}
	return len(legacy), nil
}

func cloneNotificationSelection(selection []string) []string {
	cloned := make([]string, len(selection))
	copy(cloned, selection)
	return cloned
}

func managedNotificationKey(id string, revision int64) string {
	return fmt.Sprintf("managed:%s:%d", id, revision)
}

func pendingManagedDeliveryDiscardAudit(audits []AuditEntry, id string, count int64) AuditEntry {
	entry := AuditEntry{
		Action: "notifications.pending_discarded",
		Detail: fmt.Sprintf("discarded %d pending deliveries for managed notification %s after credential rotation", count, id),
	}
	// Preserve request attribution when the caller supplied the normal update
	// audit entry. No URL, provider response, or credential material is copied.
	if len(audits) > 0 {
		entry.ActorUserID = audits[0].ActorUserID
		entry.ActorUsername = audits[0].ActorUsername
		entry.RequestID = audits[0].RequestID
		entry.SourceIP = audits[0].SourceIP
	}
	return entry
}

// keptManagedDeliveryAudit records the deliveries that a credential change
// kept, with the attribution of the update, as
// pendingManagedDeliveryDiscardAudit records discarded ones.
func keptManagedDeliveryAudit(audits []AuditEntry, id string, pending, terminal int64) AuditEntry {
	entry := pendingManagedDeliveryDiscardAudit(audits, id, 0)
	entry.Action = "notifications.pending_kept"
	entry.Detail = fmt.Sprintf("kept %d pending and %d failed deliveries for managed notification %s for its replaced credentials", pending, terminal, id)
	return entry
}

// UpdateManagedNotification atomically updates the metadata and ciphertext
// of one of the tenant's destinations. Metadata only changes keep pending
// delivery intents by moving the current revision selector to the new
// revision. Credential changes deliberately discard pending intents so a
// queued event can never be sent with stale credentials; the discard is
// recorded as a redacted security-audit event. A destination of another
// tenant or of the platform is ErrNotFound, and nothing changes.
func (ts *TenantStore) UpdateManagedNotification(ctx context.Context, id string, expectedRevision int64, name, provider string, ciphertext, nonce []byte, enabled bool) (ManagedNotification, error) {
	return ts.updateManagedNotificationWithAudits(ctx, id, expectedRevision, name, provider, ciphertext, nonce, enabled, false, nil)
}

// UpdateManagedNotificationWithAudit atomically updates one of the tenant's
// encrypted destinations, invalidates old pending deliveries, and records
// the action.
func (ts *TenantStore) UpdateManagedNotificationWithAudit(ctx context.Context, id string, expectedRevision int64, name, provider string, ciphertext, nonce []byte, enabled bool, audit AuditEntry) (ManagedNotification, error) {
	return ts.updateManagedNotificationWithAudits(ctx, id, expectedRevision, name, provider, ciphertext, nonce, enabled, false, []AuditEntry{audit})
}

// UpdateManagedNotificationKeepingPendingWithAudit is
// UpdateManagedNotificationWithAudit for an administrator who repairs a
// destination's credentials and chose to keep its alerts: a credential
// change moves the destination's unsent deliveries to the new credentials
// instead of discarding them. Queued and retrying deliveries become due at
// once with their retry and deferral budgets reset, and deliveries that
// failed for good stay failed, so they can be redelivered. The count of
// each is recorded in a notifications.pending_kept audit entry. A delivery
// that a worker is sending at that moment may also reach the old
// credentials. A metadata-only edit behaves as UpdateManagedNotificationWithAudit.
func (ts *TenantStore) UpdateManagedNotificationKeepingPendingWithAudit(ctx context.Context, id string, expectedRevision int64, name, provider string, ciphertext, nonce []byte, enabled bool, audit AuditEntry) (ManagedNotification, error) {
	return ts.updateManagedNotificationWithAudits(ctx, id, expectedRevision, name, provider, ciphertext, nonce, enabled, true, []AuditEntry{audit})
}

func (ts *TenantStore) updateManagedNotificationWithAudits(ctx context.Context, id string, expectedRevision int64, name, provider string, ciphertext, nonce []byte, enabled, keepPending bool, audits []AuditEntry) (ManagedNotification, error) {
	if err := ts.ready(); err != nil {
		return ManagedNotification{}, err
	}
	tx, err := ts.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return ManagedNotification{}, err
	}
	defer tx.Rollback()
	current, err := scanManagedNotification(tx.QueryRowContext(ctx, `SELECT `+managedNotificationColumns+` FROM managed_notifications WHERE id=? AND tenant_id=?`, id, ts.scope.id))
	if errors.Is(err, sql.ErrNoRows) {
		return ManagedNotification{}, fmt.Errorf("%w: notification %s", ErrNotFound, id)
	}
	if err != nil {
		return ManagedNotification{}, err
	}
	if current.Revision != expectedRevision {
		return ManagedNotification{}, ErrConflict
	}
	if name == "" {
		return ManagedNotification{}, errors.New("notification name is required")
	}
	if len(ciphertext) == 0 || len(nonce) == 0 {
		return ManagedNotification{}, errors.New("notification ciphertext is required")
	}
	now := time.Now().UTC()
	next := current.Revision + 1
	oldKey := managedNotificationKey(id, current.Revision)
	newKey := managedNotificationKey(id, next)
	credentialsChanged := current.Provider != provider || !bytes.Equal(current.Ciphertext, ciphertext) || !bytes.Equal(current.Nonce, nonce)
	credentialRevision := current.CredentialRevision
	if credentialsChanged {
		credentialRevision = next
	}
	// credential_revision advances only with the credentials, so an alert that
	// captured an earlier metadata revision can still be queued (see
	// resolveManagedIntentTx).
	result, err := tx.ExecContext(ctx, `UPDATE managed_notifications SET name=?,provider=?,ciphertext=?,nonce=?,enabled=?,revision=?,credential_revision=CASE WHEN ? THEN ? ELSE credential_revision END,updated_at=? WHERE id=? AND revision=? AND tenant_id=?`, name, provider, ciphertext, nonce, boolInt(enabled), next, boolInt(credentialsChanged), next, now.Format(time.RFC3339Nano), id, expectedRevision, ts.scope.id)
	if err != nil {
		return ManagedNotification{}, err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return ManagedNotification{}, ErrConflict
	}
	if credentialsChanged && keepPending {
		// Clearing the claims stops a delivery that a worker has picked up
		// but not sent yet: its claim check fails, and a later pass sends it
		// with the new credentials.
		stamp := now.Format(time.RFC3339Nano)
		moved, err := applyOutboxTransition(ctx, tx, outboxKeepPending,
			`destination LIKE ? AND sent_at IS NULL AND terminal_at='' AND coalesced_at='' AND coalesce_after_attempt=0 AND (attempt_started_at='' OR change_window_id='' OR EXISTS (
				SELECT 1 FROM change_windows AS w JOIN jobs AS j ON j.id=w.job_id
				WHERE w.id=outbox.change_window_id AND j.tenant_id=outbox.tenant_id AND w.start_at>?
			))`+ownedDestinationSQL,
			[]any{"managed:" + id + ":%", sqliteTimestamp(now), id, ts.scope.id},
			outboxChange("destination", outboxSet, "?", newKey),
			outboxChange("attempts", outboxReset, "0"),
			outboxChange("deferrals", outboxReset, "0"),
			outboxChange("next_at", outboxSet, "?", stamp),
			outboxChange("last_error", outboxReset, "''"),
			outboxChange("claim_token", outboxReset, "''"),
			outboxChange("claim_until", outboxReset, "''"),
			outboxChange("attempt_started_at", outboxReset, "''"),
		)
		if err != nil {
			return ManagedNotification{}, err
		}
		// Once a change alert crossed the provider-invocation boundary, keep
		// its claim and original selector until that attempt records an outcome.
		// A failed attempt is then coalesced instead of being retried with a
		// credential revision that intentionally replaced its destination.
		if _, err := applyOutboxTransition(ctx, tx, outboxMarkInflight,
			`destination LIKE ? AND sent_at IS NULL AND terminal_at='' AND coalesced_at='' AND attempt_started_at<>'' AND change_window_id<>'' AND event_type IN ('changes-detected','changes-reminder','changes-recovered')`+ownedDestinationSQL,
			[]any{"managed:" + id + ":%", id, ts.scope.id},
			outboxChange("coalesce_after_attempt", outboxSet, "1"),
		); err != nil {
			return ManagedNotification{}, err
		}
		failed, err := applyOutboxTransition(ctx, tx, outboxMoveTerminal,
			`destination LIKE ? AND sent_at IS NULL AND terminal_at<>''`+ownedDestinationSQL,
			[]any{"managed:" + id + ":%", id, ts.scope.id},
			outboxChange("destination", outboxSet, "?", newKey),
		)
		if err != nil {
			return ManagedNotification{}, err
		}
		pending, _ := moved.RowsAffected()
		terminal, _ := failed.RowsAffected()
		if pending > 0 || terminal > 0 {
			audits = append(audits, keptManagedDeliveryAudit(audits, id, pending, terminal))
		}
	} else if credentialsChanged {
		var pending int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE destination LIKE ? AND sent_at IS NULL AND terminal_at='' AND coalesced_at='' AND (attempt_started_at='' OR change_window_id='')`+ownedDestinationSQL, "managed:"+id+":%", id, ts.scope.id).Scan(&pending); err != nil {
			return ManagedNotification{}, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM outbox WHERE destination LIKE ? AND sent_at IS NULL AND (attempt_started_at='' OR change_window_id='')`+ownedDestinationSQL, "managed:"+id+":%", id, ts.scope.id); err != nil {
			return ManagedNotification{}, err
		}
		if _, err := applyOutboxTransition(ctx, tx, outboxMarkInflight,
			`destination LIKE ? AND sent_at IS NULL AND terminal_at='' AND coalesced_at='' AND attempt_started_at<>'' AND change_window_id<>'' AND event_type IN ('changes-detected','changes-reminder','changes-recovered')`+ownedDestinationSQL,
			[]any{"managed:" + id + ":%", id, ts.scope.id},
			outboxChange("coalesce_after_attempt", outboxSet, "1"),
		); err != nil {
			return ManagedNotification{}, err
		}
		if pending > 0 {
			audits = append(audits, pendingManagedDeliveryDiscardAudit(audits, id, pending))
		}
	} else {
		// A rename, provider-neutral enable/disable, or other metadata-only
		// edit does not invalidate an alert. Keep the row id and claim state so
		// an in-flight delivery can finish safely while its selector advances.
		if _, err := applyOutboxTransition(ctx, tx, outboxRenameDestination,
			`destination=? AND sent_at IS NULL AND terminal_at='' AND coalesced_at=''`+ownedDestinationSQL,
			[]any{oldKey, id, ts.scope.id},
			outboxChange("destination", outboxSet, "?", newKey),
		); err != nil {
			return ManagedNotification{}, err
		}
	}
	if err := ts.insertAuditEntries(ctx, tx, audits, now); err != nil {
		return ManagedNotification{}, err
	}
	if err := tx.Commit(); err != nil {
		return ManagedNotification{}, err
	}
	return ManagedNotification{ID: id, TenantID: ts.scope.id, Name: name, Provider: provider, Ciphertext: append([]byte(nil), ciphertext...), Nonce: append([]byte(nil), nonce...), Enabled: enabled, Revision: next, CredentialRevision: credentialRevision, CreatedAt: current.CreatedAt, UpdatedAt: now, ConfigImported: current.ConfigImported && !credentialsChanged}, nil
}

// DeleteManagedNotification removes one of the tenant's destinations, as
// DeleteManagedNotificationWithAudit does, without an audit record.
func (ts *TenantStore) DeleteManagedNotification(ctx context.Context, id string, expectedRevision int64) error {
	_, err := ts.deleteManagedNotificationWithAudits(ctx, id, expectedRevision, nil)
	return err
}

// DeleteManagedNotificationWithAudit removes one of the tenant's
// destinations, its pending delivery intents, its delivery health, and its
// audit row in one transaction. The same transaction removes the destination
// from the routing of every job of the tenant and from the tenant's
// application update routing, so no saved selection keeps pointing at it. It
// returns the IDs of the jobs whose routing changed. A destination of another
// tenant or of the platform is ErrNotFound, and nothing changes.
func (ts *TenantStore) DeleteManagedNotificationWithAudit(ctx context.Context, id string, expectedRevision int64, audit AuditEntry) ([]string, error) {
	return ts.deleteManagedNotificationWithAudits(ctx, id, expectedRevision, []AuditEntry{audit})
}

func (ts *TenantStore) deleteManagedNotificationWithAudits(ctx context.Context, id string, expectedRevision int64, audits []AuditEntry) ([]string, error) {
	if err := ts.ready(); err != nil {
		return nil, err
	}
	tx, err := ts.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var revision int64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM managed_notifications WHERE id=? AND tenant_id=?`, id, ts.scope.id).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: notification %s", ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	if revision != expectedRevision {
		return nil, ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM outbox WHERE destination LIKE ? AND sent_at IS NULL`+ownedDestinationSQL, "managed:"+id+":%", id, ts.scope.id); err != nil {
		return nil, err
	}
	// The delivery health goes with the destination. Left behind, it would
	// name no destination, and no tenant's totals may count it.
	if _, err := tx.ExecContext(ctx, `DELETE FROM notification_delivery_health WHERE destination_identity=?`+ownedDestinationSQL, "managed:"+id, id, ts.scope.id); err != nil {
		return nil, err
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM managed_notifications WHERE id=? AND revision=? AND tenant_id=?`, id, expectedRevision, ts.scope.id)
	if err != nil {
		return nil, err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return nil, ErrConflict
	}
	now := time.Now().UTC()
	changedJobs, err := removeNotificationDestinationFromJobsTx(ctx, tx, ts.scope.id, id, now)
	if err != nil {
		return nil, err
	}
	routingChanged, err := removeApplicationUpdateDestinationTx(ctx, tx, ts.scope.id, id)
	if err != nil {
		return nil, err
	}
	for _, jobID := range changedJobs {
		audits = append(audits, deletedDestinationRoutingAudit(audits, "job.notification_destination_removed", fmt.Sprintf("%s: removed deleted notification destination %s from job routing", jobID, id)))
	}
	if routingChanged {
		audits = append(audits, deletedDestinationRoutingAudit(audits, "notifications.update_routing", fmt.Sprintf("removed deleted notification destination %s from application update notification routing", id)))
	}
	securityChanged, err := removeSecurityAlertDestinationTx(ctx, tx, ts.scope.id, id)
	if err != nil {
		return nil, err
	}
	if securityChanged {
		audits = append(audits, deletedDestinationRoutingAudit(audits, auditSecurityRouting, fmt.Sprintf("removed deleted notification destination %s from security alert routing", id)))
	}
	if err := ts.insertAuditEntries(ctx, tx, audits, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return changedJobs, nil
}

// deletedDestinationRoutingAudit attributes an automatic routing change to the
// operator who deleted the destination. Only stable IDs enter the detail.
func deletedDestinationRoutingAudit(audits []AuditEntry, action, detail string) AuditEntry {
	entry := AuditEntry{Action: action, Detail: detail}
	if len(audits) > 0 {
		entry.ActorUserID = audits[0].ActorUserID
		entry.ActorUsername = audits[0].ActorUsername
		entry.RequestID = audits[0].RequestID
		entry.SourceIP = audits[0].SourceIP
	}
	return entry
}

type routedNotificationJob struct {
	id       string
	job      config.Job
	revision int64
}

// jobsSelectingNotificationDestinationTx reads every job of the tenant,
// archived or not, whose saved routing selects any of the given destination
// selectors. The rows are closed before the caller writes to the same
// transaction.
func jobsSelectingNotificationDestinationTx(ctx context.Context, tx *sql.Tx, tenantID string, ids ...string) ([]routedNotificationJob, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,definition_json,revision FROM jobs WHERE tenant_id=? ORDER BY id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var selecting []routedNotificationJob
	for rows.Next() {
		var item routedNotificationJob
		var raw []byte
		if err := rows.Scan(&item.id, &raw, &item.revision); err != nil {
			return nil, err
		}
		job, err := unmarshalJob(raw)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(job.NotificationDestinations, func(selector string) bool { return slices.Contains(ids, selector) }) {
			continue
		}
		item.job = job
		selecting = append(selecting, item)
	}
	return selecting, rows.Err()
}

// removeNotificationDestinationFromJobsTx drops a deleted destination from
// every job of the tenant that selected it, including archived jobs, and
// appends a job revision for each change. Routing is not part of the
// security scope, so the baseline and any in-flight scan are unaffected.
func removeNotificationDestinationFromJobsTx(ctx context.Context, tx *sql.Tx, tenantID, id string, now time.Time) ([]string, error) {
	affected, err := jobsSelectingNotificationDestinationTx(ctx, tx, tenantID, id)
	if err != nil {
		return nil, err
	}
	changed := make([]string, 0, len(affected))
	for _, item := range affected {
		legacyHash := item.job.LegacySecurityHash()
		// Keep an explicit empty selection when the deleted destination was the
		// only one: the job stays silent instead of reverting to the legacy
		// "every destination" fallback.
		item.job.NotificationDestinations = slices.DeleteFunc(cloneNotificationSelection(item.job.NotificationDestinations), func(selector string) bool { return selector == id })
		raw, err := marshalJob(item.job)
		if err != nil {
			return nil, err
		}
		next := item.revision + 1
		result, err := tx.ExecContext(ctx, `UPDATE jobs SET definition_json=?,revision=?,updated_at=? WHERE id=? AND revision=? AND tenant_id=?`, raw, next, now.Format(time.RFC3339Nano), item.id, item.revision, tenantID)
		if err != nil {
			return nil, err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return nil, ErrConflict
		}
		if err := appendJobRevisionTx(ctx, tx, item.id, next, raw, item.job.SecurityHash(), now); err != nil {
			return nil, err
		}
		// Rewriting the stored definition persists its canonical port spelling.
		// Move matching baseline metadata along, as a normal job edit does.
		if err := migrateLegacyScopeHashTx(ctx, tx, item.id, legacyHash, item.job.SecurityHash()); err != nil {
			return nil, err
		}
		changed = append(changed, item.id)
	}
	return changed, nil
}

// replaceNotificationDestinationsInJobsTx applies replacements, a map from an
// old destination selector to its replacement, to every job of the tenant
// that selects any of the old selectors, including archived jobs. Each
// changed job gets one new revision, however many of its selectors change.
// It mirrors removeNotificationDestinationFromJobsTx: a nil selection is
// never selected, so it keeps following every enabled destination, and
// routing is not part of the security scope, so baselines and in-flight
// scans are unaffected. The selection stays sorted and free of duplicates,
// as a normalized job definition is. It returns, per changed job, the old
// selectors it replaced.
func replaceNotificationDestinationsInJobsTx(ctx context.Context, tx *sql.Tx, tenantID string, replacements map[string]string, now time.Time) ([]replacedJobSelection, error) {
	selectors := make([]string, 0, len(replacements))
	for selector := range replacements {
		selectors = append(selectors, selector)
	}
	affected, err := jobsSelectingNotificationDestinationTx(ctx, tx, tenantID, selectors...)
	if err != nil {
		return nil, err
	}
	changed := make([]replacedJobSelection, 0, len(affected))
	for _, item := range affected {
		legacyHash := item.job.LegacySecurityHash()
		var replaced []string
		item.job.NotificationDestinations, replaced = replaceNotificationSelectors(item.job.NotificationDestinations, replacements)
		raw, err := marshalJob(item.job)
		if err != nil {
			return nil, err
		}
		next := item.revision + 1
		result, err := tx.ExecContext(ctx, `UPDATE jobs SET definition_json=?,revision=?,updated_at=? WHERE id=? AND revision=? AND tenant_id=?`, raw, next, now.Format(time.RFC3339Nano), item.id, item.revision, tenantID)
		if err != nil {
			return nil, err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return nil, ErrConflict
		}
		if err := appendJobRevisionTx(ctx, tx, item.id, next, raw, item.job.SecurityHash(), now); err != nil {
			return nil, err
		}
		// Rewriting the stored definition persists its canonical port spelling.
		// Move matching baseline metadata along, as a normal job edit does.
		if err := migrateLegacyScopeHashTx(ctx, tx, item.id, legacyHash, item.job.SecurityHash()); err != nil {
			return nil, err
		}
		changed = append(changed, replacedJobSelection{jobID: item.id, replaced: replaced})
	}
	return changed, nil
}

// replacedJobSelection names a job whose routing changed and the old
// selectors that were replaced in it.
type replacedJobSelection struct {
	jobID    string
	replaced []string
}

// replaceNotificationSelectors returns a sorted, duplicate-free copy of
// selection with each selector in replacements swapped for its replacement,
// and the old selectors that were found.
func replaceNotificationSelectors(selection []string, replacements map[string]string) ([]string, []string) {
	out := make([]string, 0, len(selection))
	var replaced []string
	seen := make(map[string]struct{}, len(selection))
	for _, selector := range selection {
		if replacement, ok := replacements[selector]; ok {
			replaced = append(replaced, selector)
			selector = replacement
		}
		if _, duplicate := seen[selector]; duplicate {
			continue
		}
		seen[selector] = struct{}{}
		out = append(out, selector)
	}
	slices.Sort(out)
	return out, replaced
}
