package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// EnsureDeploymentNotificationIDs returns stable opaque selectors for the
// deployment-managed destination hashes supplied by the notifier. The legacy
// hash is retained only as an internal lookup key so existing job selections
// can be translated without exposing the digest to API clients.
func (ss *SystemStore) EnsureDeploymentNotificationIDs(ctx context.Context, legacyHashes []string) (map[string]string, error) {
	result := make(map[string]string, len(legacyHashes))
	if len(legacyHashes) == 0 {
		return result, nil
	}
	tx, err := beginWriteTx(ctx, ss.store.DB)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, raw := range legacyHashes {
		hash := strings.TrimSpace(raw)
		if hash == "" {
			continue
		}
		var opaque string
		err := tx.QueryRowContext(ctx, `SELECT opaque_id FROM deployment_notification_ids WHERE legacy_hash=?`, hash).Scan(&opaque)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if errors.Is(err, sql.ErrNoRows) {
			opaque = uuid.NewString()
			if _, err = tx.ExecContext(ctx, `INSERT INTO deployment_notification_ids(legacy_hash,opaque_id,created_at) VALUES(?,?,?)`, hash, opaque, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				return nil, err
			}
		}
		result[hash] = opaque
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

// DeploymentNotificationIDs returns the opaque ID of every deployment
// destination that has one, by the legacy hash of its URL. It includes
// destinations that config.yaml no longer lists, because saved selections can
// still name them.
func (ss *SystemStore) DeploymentNotificationIDs(ctx context.Context) (map[string]string, error) {
	rows, err := ss.store.reader().QueryContext(ctx, `SELECT legacy_hash,opaque_id FROM deployment_notification_ids`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := map[string]string{}
	for rows.Next() {
		var hash, opaque string
		if err := rows.Scan(&hash, &opaque); err != nil {
			return nil, err
		}
		ids[hash] = opaque
	}
	return ids, rows.Err()
}
