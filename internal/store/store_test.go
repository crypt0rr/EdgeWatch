package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/model"
)

// openTestStore opens a fresh, fully migrated database. It copies a template
// that one real migration built for this test binary; see migratedTemplate.
func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(freshTestDatabasePath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOpenEnforcesPrivateSQLiteModes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "edgewatch.db")
	if err := os.WriteFile(path, []byte{}, 0o666); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.DB.Ping(); err != nil {
		t.Fatal(err)
	}
	if err := assertPrivateMode(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(context.Background(), `CREATE TABLE IF NOT EXISTS permission_probe (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	for _, sidecar := range []string{path + "-wal", path + "-shm"} {
		if _, statErr := os.Lstat(sidecar); statErr == nil {
			if err := assertPrivateMode(sidecar); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Existing database files are repaired on every startup, not only when
	// SQLite creates a new file.
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := assertPrivateMode(path); err != nil {
		t.Fatal(err)
	}
}

func TestOpenReportsDatabaseDirectoryContext(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	parent := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(parent, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(filepath.Join(parent, "edgewatch.db"))
	if err == nil || !strings.Contains(err.Error(), "create EdgeWatch database directory") {
		t.Fatalf("database setup error = %v, want directory context", err)
	}
}

func TestOpenEnforcesPrivateModeForSQLiteURI(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "uri.db")
	dsn := "file:" + path + "?mode=rwc"
	s, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.DB.Ping(); err != nil {
		t.Fatal(err)
	}
	if err := assertPrivateMode(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dsn); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SQLite URI was treated as a literal filename: stat=%v", err)
	}
}

func TestSQLiteArtifactPathNormalizesPlainAndURIForms(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.db")
	encoded := filepath.Join(dir, "literal%2F.db")
	tests := []struct {
		name string
		dsn  string
		want string
	}{
		{name: "plain path", dsn: plain, want: plain},
		{name: "plain path query", dsn: plain + "?mode=rwc&_busy_timeout=5000", want: plain},
		{name: "file uri query", dsn: "file:" + plain + "?mode=rwc", want: plain},
		{name: "localhost uri query", dsn: "file://localhost" + plain + "?mode=rwc", want: plain},
		{name: "encoded filename", dsn: "file:" + strings.ReplaceAll(encoded, "%", "%25") + "?mode=rwc", want: encoded},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := sqliteArtifactPath(test.dsn)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("sqliteArtifactPath(%q) = %q, want %q", test.dsn, got, test.want)
			}
		})
	}
}

func TestOpenPlainSQLiteDSNQueryEnforcesRealArtifacts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "plain-query.db")
	dsn := path + "?mode=rwc&_busy_timeout=5000"
	s, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.DB.Ping(); err != nil {
		t.Fatal(err)
	}
	if err := assertPrivateMode(path); err != nil {
		t.Fatalf("real database artifact: %v", err)
	}
	if _, err := os.Stat(dsn); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plain SQLite DSN query was treated as a literal filename: stat=%v", err)
	}
	if _, err := os.Stat(path + "-wal"); err == nil {
		if err := assertPrivateMode(path + "-wal"); err != nil {
			t.Fatalf("real WAL artifact: %v", err)
		}
	}
}

func TestSQLiteMemoryPathDetectionSupportsPlainQuery(t *testing.T) {
	t.Parallel()
	if !isSQLiteMemoryPath(":memory:?cache=shared") {
		t.Fatal("plain in-memory SQLite DSN with query was not recognized")
	}
}

func TestOpenSupportsLocalhostSQLiteURI(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "localhost.db")
	s, err := Open("file://localhost" + path + "?mode=rwc")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := assertPrivateMode(path); err != nil {
		t.Fatal(err)
	}
}

func TestOpenSupportsSQLiteMemoryURI(t *testing.T) {
	t.Parallel()
	s, err := Open("file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.authKeyPath != "" {
		t.Fatalf("memory database unexpectedly selected auth key path %q", s.authKeyPath)
	}
}

func TestScanHostIndexSupportsFilteringPaginationAndLatestRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	job := model.Scan{
		ID: "indexed-scan", JobID: "job-1", Job: "edge", StartedAt: time.Unix(100, 0).UTC(), FinishedAt: time.Unix(100, 0).UTC(), Status: "success",
		Snapshot: model.Snapshot{Hosts: []model.HostObservation{
			{Address: "198.51.100.20", AddressFamily: "IPv4", SourceTargets: []string{"edge.example"}, DNSNames: []string{"edge.example"}, Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "22,443", ScannedPortCount: 2, Ports: []model.PortObservation{{Port: 443, State: "open"}}}}},
			{Address: "2001:db8::20", AddressFamily: "IPv6", SourceTargets: []string{"2001:db8::20"}, Protocols: []model.ProtocolObservation{{Protocol: "udp", ScannedPorts: "53", ScannedPortCount: 1, Ports: []model.PortObservation{{Port: 53, State: "open|filtered"}}}}},
		}},
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO jobs(id,tenant_id,name,definition_json,enabled,archived,revision,created_at,updated_at) VALUES('job-1',?,'edge','{}',1,0,1,?,?)`, DefaultTenantID, time.Unix(1, 0).UTC().Format(time.RFC3339Nano), time.Unix(1, 0).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := s.System().SaveScan(ctx, job); err != nil {
		t.Fatal(err)
	}
	tcp := "tcp"
	open := true
	page, err := defaultTenant(s).ListScanHostsPage(ctx, job.ID, "edge.example", tcp, &open, 1, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Host.Address != "198.51.100.20" {
		t.Fatalf("indexed TCP page = %#v, %v", page, err)
	}
	if _, err := defaultTenant(s).GetScanHost(ctx, job.ID, "2001:0db8::20"); err != nil {
		t.Fatalf("normalized IPv6 lookup failed: %v", err)
	}
	udp := "udp"
	page, err = defaultTenant(s).ListScanHostsPage(ctx, job.ID, "", udp, &open, 50, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Host.Address != "2001:db8::20" {
		t.Fatalf("indexed UDP page = %#v, %v", page, err)
	}
	latest, err := defaultTenant(s).ListLatestScanHostsPage(ctx, "", "", nil, 50, 0)
	if err != nil || latest.Total != 2 || len(latest.Items) != 2 {
		t.Fatalf("latest indexed page = %#v, %v", latest, err)
	}
	if _, _, err := defaultTenant(s).RuntimeBaselineMeta(ctx, "job-1"); err != nil {
		t.Fatal(err)
	}
	indexed, err := defaultTenant(s).ScanHostIndexExists(ctx, job.ID)
	if err != nil || !indexed {
		t.Fatalf("scan host index marker = %v, %v", indexed, err)
	}
	missing := "does-not-match"
	empty, err := defaultTenant(s).ListScanHostsPage(ctx, job.ID, missing, "", nil, 50, 0)
	if err != nil || empty.Total != 0 || len(empty.Items) != 0 {
		t.Fatalf("empty indexed filter = %#v, %v", empty, err)
	}
}

func TestHostSearchPunctuationUsesLiteralFTSPhrases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	insertJobRows(t, s, "job-underscore", "job-underscore-x", "job-wildcard")
	for _, scan := range []model.Scan{
		{ID: "literal-underscore", JobID: "job-underscore", Job: "edge_core", StartedAt: time.Unix(100, 0).UTC(), FinishedAt: time.Unix(100, 0).UTC(), Status: "success", Snapshot: model.Snapshot{Hosts: []model.HostObservation{{Address: "198.51.100.1"}}}},
		{ID: "literal-underscore-x", JobID: "job-underscore-x", Job: "edge_x", StartedAt: time.Unix(101, 0).UTC(), FinishedAt: time.Unix(101, 0).UTC(), Status: "success", Snapshot: model.Snapshot{Hosts: []model.HostObservation{{Address: "198.51.100.2"}}}},
		{ID: "wildcard-lookalike", JobID: "job-wildcard", Job: "axb", StartedAt: time.Unix(102, 0).UTC(), FinishedAt: time.Unix(102, 0).UTC(), Status: "success", Snapshot: model.Snapshot{Hosts: []model.HostObservation{{Address: "198.51.100.3"}}}},
	} {
		if err := s.System().SaveScan(ctx, scan); err != nil {
			t.Fatal(err)
		}
	}
	page, err := defaultTenant(s).ListLatestScanHostsPage(ctx, "edge_x", "", nil, 50, 0)
	if err != nil || page.Total != 1 || page.Items[0].Job != "edge_x" {
		t.Fatalf("literal underscore search = %#v, %v", page, err)
	}
	page, err = defaultTenant(s).ListLatestScanHostsPage(ctx, "a%b", "", nil, 50, 0)
	if err != nil || page.Total != 0 {
		t.Fatalf("literal percent search = %#v, %v", page, err)
	}
	page, err = defaultTenant(s).ListLatestScanHostsPage(ctx, "axb", "", nil, 50, 0)
	if err != nil || page.Total != 1 || page.Items[0].Job != "axb" {
		t.Fatalf("normal literal search = %#v, %v", page, err)
	}
}

func TestHostSearchQueryBoundsApplyToAllIndexedPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	for _, query := range []string{"1", "ab"} {
		if err := ValidateHostSearchQuery(query); !errors.Is(err, ErrHostSearchQueryTooShort) {
			t.Errorf("ValidateHostSearchQuery(%q) = %v", query, err)
		}
		if _, err := defaultTenant(s).ListLatestScanHostsPage(ctx, query, "", nil, 50, 0); !errors.Is(err, ErrHostSearchQueryTooShort) {
			t.Errorf("latest host query %q error = %v", query, err)
		}
		if _, err := defaultTenant(s).ListScanHostsPage(ctx, "missing", query, "", nil, 50, 0); !errors.Is(err, ErrHostSearchQueryTooShort) {
			t.Errorf("scan host query %q error = %v", query, err)
		}
		if _, err := defaultTenant(s).ListBaselineHostsPage(ctx, "missing", query, "", nil, 50, 0); !errors.Is(err, ErrHostSearchQueryTooShort) {
			t.Errorf("baseline host query %q error = %v", query, err)
		}
	}
	query := strings.Repeat("x", MaxHostSearchQueryRunes+1)
	if err := ValidateHostSearchQuery(query); !errors.Is(err, ErrHostSearchQueryTooLong) {
		t.Fatalf("overlong query error = %v", err)
	}
}

func TestLatestScanHostProjectionPreservesSuccessfulOrdering(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	insertJobRows(t, s, "job")
	host := func(address, state string) model.HostObservation {
		return model.HostObservation{Address: address, AddressFamily: "IPv4", Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "443", ScannedPortCount: 1, Ports: []model.PortObservation{{Port: 443, State: state}}}}}
	}
	scans := []model.Scan{
		{ID: "projection-new", JobID: "job", Job: "edge", StartedAt: time.Unix(200, 0).UTC(), FinishedAt: time.Unix(200, 0).UTC(), Status: "success", Snapshot: model.Snapshot{Hosts: []model.HostObservation{host("198.51.100.7", "open")}}},
		{ID: "projection-old", JobID: "job", Job: "edge", StartedAt: time.Unix(100, 0).UTC(), FinishedAt: time.Unix(100, 0).UTC(), Status: "success", Snapshot: model.Snapshot{Hosts: []model.HostObservation{host("198.51.100.7", "closed")}}},
		{ID: "projection-failed", JobID: "job", Job: "edge", StartedAt: time.Unix(300, 0).UTC(), FinishedAt: time.Unix(300, 0).UTC(), Status: "failed", Snapshot: model.Snapshot{Hosts: []model.HostObservation{host("198.51.100.7", "closed")}}},
	}
	for _, scan := range scans {
		if err := s.System().SaveScan(ctx, scan); err != nil {
			t.Fatal(err)
		}
	}
	page, err := defaultTenant(s).ListLatestScanHostsPage(ctx, "", "", nil, 50, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("projection page = %#v, %v", page, err)
	}
	if got := page.Items[0].ScanID; got != "projection-new" {
		t.Fatalf("projection selected %q, want newest successful scan", got)
	}
	if got := page.Items[0].Host.Protocols[0].Ports[0].State; got != "open" {
		t.Fatalf("projection retained state %q, want open", got)
	}
}

func TestLatestScanHostProjectionRebuildsAfterSourceRemoval(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	insertJobRows(t, s, "job")
	makeScan := func(id string, finished time.Time, state string) model.Scan {
		return model.Scan{ID: id, JobID: "job", Job: "edge", StartedAt: finished, FinishedAt: finished, Status: "success", Snapshot: model.Snapshot{Hosts: []model.HostObservation{{Address: "198.51.100.8", AddressFamily: "IPv4", Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "443", ScannedPortCount: 1, Ports: []model.PortObservation{{Port: 443, State: state}}}}}}}}
	}
	if err := s.System().SaveScan(ctx, makeScan("projection-retained", time.Unix(100, 0).UTC(), "closed")); err != nil {
		t.Fatal(err)
	}
	if err := s.System().SaveScan(ctx, makeScan("projection-removed", time.Unix(200, 0).UTC(), "open")); err != nil {
		t.Fatal(err)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM scans WHERE id=?`, "projection-removed"); err != nil {
		t.Fatal(err)
	}
	if err := rebuildLatestScanHostsTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	page, err := defaultTenant(s).ListLatestScanHostsPage(ctx, "", "", nil, 50, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("rebuilt projection page = %#v, %v", page, err)
	}
	if got := page.Items[0].ScanID; got != "projection-retained" {
		t.Fatalf("rebuilt projection selected %q, want retained source", got)
	}
}

func TestHostSearchIndexCoversServiceFieldsAndProjectionUpdates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	insertJobRows(t, s, "search-job")
	job := model.Scan{
		ID: "search-scan", JobID: "search-job", Job: "Production edge", StartedAt: time.Unix(500, 0).UTC(), FinishedAt: time.Unix(500, 0).UTC(), Status: "success",
		Snapshot: model.Snapshot{Hosts: []model.HostObservation{
			{
				Address:       "198.51.100.44",
				SourceTargets: []string{"router.example"},
				Hostnames:     []model.Hostname{{Name: "edge-router.example"}},
				Protocols: []model.ProtocolObservation{{
					Protocol:           "tcp",
					ScannedPorts:       "443",
					ScannedPortCount:   1,
					NSEOutput:          []string{"evidence-must-not-be-indexed"},
					CommandFingerprint: "fingerprint-must-not-be-indexed",
					Ports:              []model.PortObservation{{Port: 443, State: "open", Service: &model.ServiceObservation{Name: "https", Product: "nginx", Version: "1.25"}}},
				}},
			},
			{Address: "2001:db8::44", DNSNames: []string{"node-v6.example"}, Protocols: []model.ProtocolObservation{{Protocol: "udp", ScannedPorts: "53", ScannedPortCount: 1}}},
		}},
	}
	if err := s.System().SaveScan(ctx, job); err != nil {
		t.Fatal(err)
	}
	var searchText, indexedContent string
	if err := s.DB.QueryRowContext(ctx, `SELECT search_text FROM latest_scan_hosts WHERE address=?`, "198.51.100.44").Scan(&searchText); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(searchText, "nginx") || strings.Contains(searchText, "evidence-must-not-be-indexed") || strings.Contains(searchText, "fingerprint-must-not-be-indexed") {
		t.Fatalf("bounded host search text = %q", searchText)
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT content FROM latest_host_search WHERE address=?`, "198.51.100.44").Scan(&indexedContent); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(indexedContent, "evidence-must-not-be-indexed") || strings.Contains(indexedContent, "fingerprint-must-not-be-indexed") {
		t.Fatalf("FTS indexed unbounded host evidence: %q", indexedContent)
	}
	if len(indexedContent) > maxHostSearchTextBytes {
		t.Fatalf("FTS document length %d exceeds %d bytes", len(indexedContent), maxHostSearchTextBytes)
	}
	for _, tc := range []struct {
		query     string
		addresses []string
	}{
		{"nginx", []string{"198.51.100.44"}},
		{"edge-router", []string{"198.51.100.44"}},
		{"production", []string{"198.51.100.44", "2001:db8::44"}},
		{"router.example", []string{"198.51.100.44"}},
		{"198.51.100.4", []string{"198.51.100.44"}},
		{"db8::", []string{"2001:db8::44"}},
		{"node-v6", []string{"2001:db8::44"}},
	} {
		page, err := defaultTenant(s).ListLatestScanHostsPage(ctx, tc.query, "", nil, 50, 0)
		if err != nil {
			t.Fatalf("search %q: %v", tc.query, err)
		}
		addresses := make([]string, 0, len(page.Items))
		for _, item := range page.Items {
			addresses = append(addresses, item.Host.Address)
		}
		slices.Sort(addresses)
		if page.Total != len(tc.addresses) || !slices.Equal(addresses, tc.addresses) {
			t.Fatalf("search %q returned %#v", tc.query, page)
		}
	}
	page, err := defaultTenant(s).ListLatestScanHostsPage(ctx, "   ", "", nil, 50, 0)
	if err != nil || page.Total != 2 {
		t.Fatalf("whitespace-only search = %#v, %v; want an unfiltered page", page, err)
	}

	// The FTS virtual-table plan proves the search predicate is served by the
	// normalized index rather than a LIKE over host_json.
	searchSQL, searchArgs := latestScanHostsPageQueries(DefaultTenantID, "nginx", "", nil).segment(false, 50, 0)
	rows, err := s.DB.QueryContext(ctx, `EXPLAIN QUERY PLAN `+searchSQL, searchArgs...)
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		plan = append(plan, strings.ToLower(detail))
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(plan, " "), "virtual table") {
		t.Fatalf("search query did not use FTS virtual table: %v", plan)
	}
	if !strings.Contains(strings.Join(plan, " "), "rowid") {
		t.Fatalf("search query did not use rowid-scoped host join: %v", plan)
	}

	// Direct projection writes are covered by triggers as well, which keeps
	// supported maintenance/test fixtures searchable without Go-side hooks.
	if _, err := s.DB.ExecContext(ctx, `UPDATE latest_scan_hosts SET job=? WHERE address=?`, "Database edge", "198.51.100.44"); err != nil {
		t.Fatal(err)
	}
	page, err = defaultTenant(s).ListLatestScanHostsPage(ctx, "database", "", nil, 50, 0)
	if err != nil || page.Total != 1 {
		t.Fatalf("updated projection search = %#v, %v", page, err)
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM latest_scan_hosts WHERE address=?`, "198.51.100.44"); err != nil {
		t.Fatal(err)
	}
	page, err = defaultTenant(s).ListLatestScanHostsPage(ctx, "database", "", nil, 50, 0)
	if err != nil || page.Total != 0 {
		t.Fatalf("deleted projection search = %#v, %v", page, err)
	}
}

func TestHostSearchContentIsBoundedForLargeEvidence(t *testing.T) {
	t.Parallel()
	ports := make([]model.PortObservation, 10000)
	for i := range ports {
		ports[i] = model.PortObservation{Port: i + 1, State: "open", Service: &model.ServiceObservation{Product: fmt.Sprintf("product-%d", i), Version: strings.Repeat("v", 16)}}
	}
	ports[len(ports)-1].Service.Name = "lateuniqueservice"
	content := hostSearchContent("large-job", model.HostObservation{
		Address:   "203.0.113.44",
		Protocols: []model.ProtocolObservation{{Protocol: "tcp", Ports: ports}},
	})
	if len(content) > maxHostSearchTextBytes {
		t.Fatalf("host search content length %d exceeds %d", len(content), maxHostSearchTextBytes)
	}
	if !strings.Contains(content, "203.0.113.44") {
		t.Fatalf("bounded host search content lost identity fields: %q", content[:min(len(content), 200)])
	}
	if !strings.Contains(content, "lateuniqueservice") {
		t.Fatal("bounded host search content dropped a late service name behind verbose port data")
	}
}

func TestOpenRejectsSQLiteSidecarSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "symlink.db")
	if err := os.WriteFile(path+"-wal", []byte("sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + "-wal"); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "outside-wal")
	if err := os.WriteFile(target, []byte("sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+"-wal"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("sidecar symlink was accepted: %v", err)
	}
}

func TestSQLiteMemoryPathDetectionDoesNotSkipFilesystemNames(t *testing.T) {
	t.Parallel()
	if !isSQLiteMemoryPath(":memory:") || !isSQLiteMemoryPath("file:shared?mode=memory&cache=shared") {
		t.Fatal("memory SQLite paths were not recognized")
	}
	for _, path := range []string{"/tmp/mode=memory.db", "file:disk.db?mode=rwc"} {
		if isSQLiteMemoryPath(path) {
			t.Fatalf("filesystem SQLite path was misclassified as memory: %s", path)
		}
	}
}

func TestSQLiteConnectionScopedPragmasReapplyAfterConnectionRecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	// Force database/sql to close an idle physical connection. The next query
	// must receive the same connection-scoped settings as the first one.
	s.DB.SetMaxOpenConns(1)
	s.DB.SetMaxIdleConns(0)
	var probe int
	if err := s.DB.QueryRowContext(ctx, `SELECT 1`).Scan(&probe); err != nil {
		t.Fatal(err)
	}
	if probe != 1 {
		t.Fatalf("connection-recycling probe = %d, want 1", probe)
	}
	// With no idle connections allowed, completing QueryRow releases and
	// recycles the physical connection. The following query opens a fresh one.
	var foreignKeys, busyTimeout int
	if err := s.DB.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busyTimeout); err != nil {
		t.Fatal(err)
	}
	if foreignKeys != 1 || busyTimeout != 5000 {
		t.Fatalf("connection pragmas after recycle = foreign_keys=%d busy_timeout=%d", foreignKeys, busyTimeout)
	}
}

func assertPrivateMode(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 || mode&0o700 != 0o600 {
		return fmt.Errorf("%s mode is %o, want 0600", path, mode)
	}
	return nil
}

func TestScanStateAndEventPersistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	scan := model.Scan{ID: "scan-1", Job: "job", StartedAt: time.Now(), FinishedAt: time.Now(), Status: "success", ConfigHash: "hash", Snapshot: model.Snapshot{}}
	if err := s.System().SaveScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	got, err := defaultTenant(s).GetScan(ctx, "scan-1")
	if err != nil || got.Job != "job" {
		t.Fatalf("scan: %#v %v", got, err)
	}
	events, err := s.System().UpdateState(ctx, "job", func(state *model.JobState) ([]model.Event, error) {
		state.BaselineScanID = "scan-1"
		return []model.Event{{Type: "test", Job: "job", ScanID: "scan-1", CreatedAt: time.Now()}}, nil
	})
	if err != nil || len(events) != 1 {
		t.Fatal(err)
	}
	history, err := defaultTenant(s).ListEvents(ctx, "job", 10)
	if err != nil || len(history) != 1 {
		t.Fatalf("events: %#v %v", history, err)
	}
}

func TestScanComparisonMetadataRoundTrips(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	wantChange := model.Change{Key: "port|127.0.0.1|tcp|443", Kind: "port", Severity: "critical", Target: "127.0.0.1", Protocol: "tcp", Port: 443, Old: "closed", New: "open"}
	want := model.Scan{ID: "comparison-scan", Job: "job", StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: "scope-hash", BaselineScanID: "baseline-scan", BaselineConfigHash: "baseline-hash", Changes: []model.Change{wantChange}, Snapshot: model.Snapshot{}}
	if err := s.System().SaveScan(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := defaultTenant(s).GetScan(ctx, want.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.BaselineScanID != want.BaselineScanID || got.BaselineConfigHash != want.BaselineConfigHash || len(got.Changes) != 1 || got.Changes[0] != wantChange {
		t.Fatalf("comparison metadata did not round-trip: %#v", got)
	}
}

func TestScanComparisonQueryDoesNotLoadSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	insertJobRows(t, s, "job")
	now := time.Now().UTC()
	large := model.Snapshot{Units: []model.Unit{{Target: "127.0.0.1", Protocol: "tcp", Ports: make([]model.PortState, 4096)}}}
	for i := range large.Units[0].Ports {
		large.Units[0].Ports[i] = model.PortState{Port: i + 1, State: "open", Evidence: []string{"127.0.0.1"}}
	}
	scan := model.Scan{ID: "metadata-only", JobID: "job", Job: "job", StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: "scope", BaselineScanID: "baseline", BaselineConfigHash: "scope", Changes: []model.Change{{Key: "port|127.0.0.1|tcp|1", Kind: "port", Severity: "critical", Target: "127.0.0.1", Protocol: "tcp", Port: 1, Old: "closed", New: "open"}}, Snapshot: large}
	if err := s.System().SaveScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	summary, changes, err := defaultTenant(s).GetScanComparison(ctx, scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.ID != scan.ID || summary.BaselineScanID != scan.BaselineScanID || len(changes) != 1 {
		t.Fatalf("unexpected metadata comparison: %#v %#v", summary, changes)
	}
}

func TestScanChangesPagePaginatesWithoutLoadingSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	insertJobRows(t, s, "job")
	now := time.Now().UTC()
	changes := []model.Change{
		{Key: "port|127.0.0.1|tcp|1", Kind: "port", Severity: "critical", Target: "127.0.0.1", Protocol: "tcp", Port: 1, Old: "closed", New: "open"},
		{Key: "port|127.0.0.1|tcp|2", Kind: "port", Severity: "critical", Target: "127.0.0.1", Protocol: "tcp", Port: 2, Old: "closed", New: "open"},
		{Key: "port|127.0.0.1|tcp|3", Kind: "port", Severity: "critical", Target: "127.0.0.1", Protocol: "tcp", Port: 3, Old: "closed", New: "open"},
	}
	large := model.Snapshot{Units: []model.Unit{{Target: "127.0.0.1", Protocol: "tcp", Ports: make([]model.PortState, 8192)}}}
	if err := s.System().SaveScan(ctx, model.Scan{ID: "paged-changes", JobID: "job", Job: "job", StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: "scope", BaselineScanID: "baseline", BaselineConfigHash: "scope", Changes: changes, Snapshot: large}); err != nil {
		t.Fatal(err)
	}
	page, err := defaultTenant(s).ListScanChangesPage(ctx, "paged-changes", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != len(changes) || len(page.Items) != 1 || page.Items[0].Port != 2 {
		t.Fatalf("unexpected paged changes: %#v", page)
	}
}

func TestScanResultsPagePaginatesSnapshotUnits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	insertJobRows(t, s, "job")
	now := time.Now().UTC()
	units := []model.Unit{
		{Target: "192.0.2.1", Protocol: "tcp", Ports: []model.PortState{{Port: 1, State: "open"}}},
		{Target: "192.0.2.2", Protocol: "tcp", Ports: []model.PortState{{Port: 2, State: "open"}}},
	}
	if err := s.System().SaveScan(ctx, model.Scan{ID: "paged-results", JobID: "job", Job: "job", StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: "scope", Snapshot: model.Snapshot{Units: units}}); err != nil {
		t.Fatal(err)
	}
	page, err := defaultTenant(s).ListScanResultsPage(ctx, "paged-results", 1, 1)
	if err != nil || page.Total != len(units) || len(page.Items) != 1 || page.Items[0].Target != "192.0.2.2" {
		t.Fatalf("unexpected paged results: %#v, err=%v", page, err)
	}
}

func TestScanResultsPageUsesUnitsProjectionForLargeScan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	units := make([]model.Unit, 65_536)
	for i := range units {
		units[i] = model.Unit{Target: fmt.Sprintf("192.0.%d.%d", i/256, i%256), Protocol: "tcp"}
	}
	results, err := json.Marshal(units)
	if err != nil {
		t.Fatal(err)
	}
	stamp := sqliteTimestamp(time.Now().UTC())
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO scans(id,job,started_at,finished_at,status,config_hash,snapshot_json,results_json,results_unit_count,coverage_summary_json)
		VALUES('large-results','large',?,?,'success','hash','{',?,?,'{}')`, stamp, stamp, results, len(units)); err != nil {
		// Keep malformed legacy full evidence in the fixture: the projection
		// endpoint must page without touching or decoding it.
		t.Fatal(err)
	}
	page, err := defaultTenant(s).ListScanResultsPage(ctx, "large-results", 1, len(units)-1)
	if err != nil || page.Total != len(units) || len(page.Items) != 1 || page.Items[0].Target != units[len(units)-1].Target {
		t.Fatalf("large projected result page = total %d items %#v, err %v", page.Total, page.Items, err)
	}
}

func TestScanResultsPageTreatsNullOrMissingUnitsAsEmpty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, tc := range []struct {
		id       string
		snapshot string
	}{
		{id: "null-units-results", snapshot: `{"units":null}`},
		{id: "missing-units-results", snapshot: `{"status":"failed"}`},
	} {
		if _, err := s.DB.ExecContext(ctx, `INSERT INTO scans(id,job,started_at,finished_at,status,error,nmap_version,config_hash,snapshot_json) VALUES(?,?,?,?,?,?,?,?,?)`, tc.id, "results", now, now, "failed", "scan did not complete", "Nmap", "hash", []byte(tc.snapshot)); err != nil {
			t.Fatal(err)
		}
		page, err := defaultTenant(s).ListScanResultsPage(ctx, tc.id, 50, 0)
		if err != nil {
			t.Fatalf("%s: %v", tc.id, err)
		}
		if page.Total != 0 || len(page.Items) != 0 {
			t.Fatalf("%s: page=%#v, want an empty result page", tc.id, page)
		}
	}
	nowTime := time.Now().UTC()
	if err := s.System().SaveScan(ctx, model.Scan{ID: "fresh-empty-projection", Job: "results", StartedAt: nowTime, FinishedAt: nowTime, Status: "failed", ConfigHash: "hash"}); err != nil {
		t.Fatalf("save fresh scan with no units: %v", err)
	}
	page, err := defaultTenant(s).ListScanResultsPage(ctx, "fresh-empty-projection", 50, 0)
	if err != nil || page.Total != 0 || len(page.Items) != 0 {
		t.Fatalf("fresh empty results projection: page=%#v, err=%v", page, err)
	}
}

func TestRuntimeAndNotificationIntentCommitTogether(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("job"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(s).CreateManagedNotification(ctx, "destination-b", "Test destination", "generic", []byte{1}, []byte{2}, true); err != nil {
		t.Fatal(err)
	}
	destinations := []string{"destination-a", "managed:destination-b:2"}
	events, err := s.System().UpdateRuntimeWithOutbox(ctx, record.ID, destinations, func(state *model.JobState) ([]model.Event, error) {
		state.ConsecutiveFailures = 3
		return []model.Event{{Type: "alert", Job: "job", ScanID: "scan", Message: "changed", CreatedAt: time.Now().UTC()}}, nil
	})
	if err != nil || len(events) != 1 {
		t.Fatalf("runtime transition: %#v %v", events, err)
	}
	var count int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("notification intent rows = %d, want one valid row", count)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil || state.ConsecutiveFailures != 3 {
		t.Fatalf("runtime state: %#v %v", state, err)
	}
}

func TestEventPayloadsAreBoundedWithOverflowSummary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("bounded-event"))
	if err != nil {
		t.Fatal(err)
	}
	changes := make([]model.Change, 5000)
	for i := range changes {
		changes[i] = model.Change{Key: "port|127.0.0.1|tcp|" + strconv.Itoa(i+1), Kind: "port", Severity: "critical", Target: "127.0.0.1", Protocol: "tcp", Port: i + 1, Old: "closed", New: "open"}
	}
	events, err := s.System().UpdateRuntimeWithOutbox(ctx, record.ID, []string{"destination"}, func(state *model.JobState) ([]model.Event, error) {
		return []model.Event{{Type: "changes-detected", Job: record.Job.Name, Changes: changes, CreatedAt: time.Now().UTC()}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || !events[0].ChangesTruncated || events[0].ChangesCount != len(changes) || len(events[0].Changes) != 0 {
		t.Fatalf("event was not summarized: %#v", events[0])
	}
	var eventPayload, outboxPayload []byte
	if err := s.DB.QueryRowContext(ctx, `SELECT payload_json FROM events WHERE job_id=?`, record.ID).Scan(&eventPayload); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT payload_json FROM outbox WHERE destination=?`, "destination").Scan(&outboxPayload); err != nil {
		t.Fatal(err)
	}
	if len(eventPayload) > model.EventPayloadLimit || len(outboxPayload) > model.EventPayloadLimit {
		t.Fatalf("payload exceeds limit: event=%d outbox=%d", len(eventPayload), len(outboxPayload))
	}
	var stored model.Event
	if err := json.Unmarshal(eventPayload, &stored); err != nil {
		t.Fatal(err)
	}
	if !stored.ChangesTruncated || stored.ChangesCount != len(changes) {
		t.Fatalf("stored overflow summary missing: %#v", stored)
	}
}

func TestDeleteExpiredSessionsKeepsActiveSessions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := createTestSession(ctx, s, LegacyAdminUserID, "expired", "csrf-expired", now.Add(-2*time.Hour), now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := createTestSession(ctx, s, LegacyAdminUserID, "active", "csrf-active", now.Add(-time.Minute), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	removed, err := s.DeleteExpiredSessions(ctx, now)
	if err != nil || removed != 1 {
		t.Fatalf("removed sessions = %d, err=%v", removed, err)
	}
	if _, err := s.GetSession(ctx, "expired"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session still exists: %v", err)
	}
	if _, err := s.GetSession(ctx, "active"); err != nil {
		t.Fatalf("active session was removed: %v", err)
	}
}

func TestIncidentPagesUseSQLiteJSONPagination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	first, err := defaultTenant(s).CreateJob(ctx, testJob("incident-a"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := defaultTenant(s).CreateJob(ctx, testJob("incident-b"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	makeState := func(jobID string, port int) error {
		_, err := s.System().UpdateRuntime(ctx, jobID, func(state *model.JobState) ([]model.Event, error) {
			state.Incidents[fmt.Sprintf("port|127.0.0.1|tcp|%d", port)] = model.Incident{Change: model.Change{Key: fmt.Sprintf("port|127.0.0.1|tcp|%d", port), Target: "127.0.0.1", Protocol: "tcp", Port: port, Old: "closed", New: "open", Severity: "critical"}, OpenedAt: now, LastSeenAt: now}
			return nil, nil
		})
		return err
	}
	if err := makeState(first.ID, 1); err != nil {
		t.Fatal(err)
	}
	if err := makeState(second.ID, 2); err != nil {
		t.Fatal(err)
	}
	jobPage, err := defaultTenant(s).ListJobIncidentsPage(ctx, first.ID, 1, 0)
	if err != nil || jobPage.Total != 1 || len(jobPage.Items) != 1 || jobPage.Items[0].Change.Port != 1 {
		t.Fatalf("job incident page = %#v, err=%v", jobPage, err)
	}
	globalPage, err := defaultTenant(s).ListIncidentsPage(ctx, 1, 1)
	if err != nil || globalPage.Total != 2 || len(globalPage.Items) != 1 || globalPage.Items[0].Job != "incident-b" {
		t.Fatalf("global incident page = %#v, err=%v", globalPage, err)
	}
}

func TestSessionAuditFailureRollsBackAuthenticationMutation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	if err := s.SaveAdmin(ctx, Admin{Username: "admin", PasswordHash: "hash", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	admin, err := s.GetAdmin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`CREATE TRIGGER fail_session_audit BEFORE INSERT ON security_audit BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	err = s.CreateSignInSession(ctx, SignInSession{UserID: LegacyAdminUserID, PasswordHash: admin.PasswordHash, Revision: admin.Revision, Factor: NoSignInFactor, IDHash: "session", CSRF: "csrf", Created: now, Expires: now.Add(time.Hour), Audit: AuditEntry{Action: "admin.login", Detail: "successful login", ActorUserID: LegacyAdminUserID}})
	if !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected audit failure, got %v", err)
	}
	if _, err := s.GetSession(ctx, "session"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session committed despite audit failure: %v", err)
	}
}

func TestFinalizeManagedScanCommitsScanAndRuntimeTogether(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("finalize"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scan := model.Scan{
		ID: "finalize-scan", JobID: record.ID, JobRevision: record.Revision, Job: record.Job.Name,
		StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: record.Job.SecurityHash(),
		Snapshot: model.Snapshot{},
	}
	events, err := s.System().FinalizeManagedScan(ctx, &scan, record.ID, scan.ConfigHash, nil, func(state *model.JobState, current *model.Scan) ([]model.Event, error) {
		state.BaselineScanID = current.ID
		return []model.Event{{Type: "finalized", Job: current.Job, ScanID: current.ID, Message: "finalized", CreatedAt: now}}, nil
	})
	if err != nil || len(events) != 1 {
		t.Fatalf("finalization: %#v %v", events, err)
	}
	if _, err := defaultTenant(s).GetScan(ctx, scan.ID); err != nil {
		t.Fatalf("scan was not persisted: %v", err)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.BaselineScanID != scan.ID {
		t.Fatalf("runtime state was not persisted with scan: %#v", state)
	}
	history, err := defaultTenant(s).ListJobEvents(ctx, record.ID, 10)
	if err != nil || len(history) != 1 || history[0].JobID != record.ID {
		t.Fatalf("event was not persisted with scan: %#v %v", history, err)
	}
}

func TestFinalizeManagedScanRetainsSupersededScan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("superseded-finalize"))
	if err != nil {
		t.Fatal(err)
	}
	oldHash := record.Job.SecurityHash()
	changed := record.Job
	changed.Targets = []string{"127.0.0.2"}
	if _, _, err := defaultTenant(s).UpdateJob(ctx, record.ID, record.Revision, changed, true, false, true); err != nil {
		t.Fatal(err)
	}
	scan := model.Scan{
		ID: "superseded-scan", JobID: record.ID, JobRevision: record.Revision, Job: record.Job.Name,
		StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Status: "success",
		ConfigHash: oldHash, Snapshot: model.Snapshot{},
	}
	_, err = s.System().FinalizeManagedScan(ctx, &scan, record.ID, oldHash, nil, func(state *model.JobState, current *model.Scan) ([]model.Event, error) {
		t.Fatal("superseded scan mutated runtime")
		return nil, nil
	})
	if !errors.Is(err, ErrJobRevisionChanged) {
		t.Fatalf("expected superseded revision error, got %v", err)
	}
	if stored, err := defaultTenant(s).GetScan(ctx, scan.ID); err != nil {
		t.Fatalf("superseded scan was not retained: %v", err)
	} else if stored.Comparison != model.ScanComparisonNotCompared {
		// A legacy marker would let the console diff it against the new
		// scope's baseline.
		t.Fatalf("superseded scan comparison = %q, want %q", stored.Comparison, model.ScanComparisonNotCompared)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.BaselineScanID != "" {
		t.Fatalf("superseded scan mutated runtime state: %#v", state)
	}
}

func TestFinalizeManagedScanSerializesWithBaselineReset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("finalize-reset"))
	if err != nil {
		t.Fatal(err)
	}
	scan := model.Scan{
		ID: "finalize-reset-scan", JobID: record.ID, JobRevision: record.Revision, Job: record.Job.Name,
		StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Status: "success",
		ConfigHash: record.Job.SecurityHash(), Snapshot: model.Snapshot{},
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	finalizeDone := make(chan error, 1)
	go func() {
		_, finalizeErr := s.System().FinalizeManagedScan(ctx, &scan, record.ID, scan.ConfigHash, nil, func(state *model.JobState, current *model.Scan) ([]model.Event, error) {
			close(entered)
			<-release
			state.BaselineScanID = current.ID
			return nil, nil
		})
		finalizeDone <- finalizeErr
	}()
	select {
	case <-entered:
	case <-time.After(20 * time.Second):
		t.Fatal("finalization callback did not start")
	}
	resetDone := make(chan error, 1)
	go func() {
		_, resetErr := defaultTenant(s).ResetRuntime(ctx, record.ID, record.Job.Name)
		resetDone <- resetErr
	}()
	select {
	case err := <-resetDone:
		t.Fatalf("baseline reset interleaved with finalization: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-finalizeDone; err != nil {
		t.Fatal(err)
	}
	if err := <-resetDone; err != nil {
		t.Fatal(err)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.BaselineScanID != "" {
		t.Fatalf("reset did not apply after serialized finalization: %#v", state)
	}
	if _, err := defaultTenant(s).GetScan(ctx, scan.ID); err != nil {
		t.Fatalf("scan was not persisted: %v", err)
	}
}

func TestSaveAdminSecurityRollsBackCredentialAndSessionsTogether(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	oldHash := "old-password-hash"
	newHash := "new-password-hash"
	admin := Admin{Username: "admin", PasswordHash: oldHash, CreatedAt: now, UpdatedAt: now}
	if err := s.SaveAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := createTestSession(ctx, s, LegacyAdminUserID, "session-hash", "csrf", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`CREATE TRIGGER fail_security_audit BEFORE INSERT ON security_audit BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	admin.PasswordHash, admin.UpdatedAt = newHash, now.Add(time.Minute)
	if err := s.SaveAdminSecurity(ctx, admin, nil, false, true, "admin.password_changed", "password changed"); err == nil {
		t.Fatal("security mutation unexpectedly committed with a failing audit insert")
	}
	var sessions int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if sessions != 1 {
		t.Fatalf("session revocation was not rolled back: %d", sessions)
	}
	got, err := s.GetAdmin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash != oldHash {
		t.Fatal("administrator password changed despite transaction rollback")
	}
}

func TestSaveAdminSecurityRollsBackTOTPWhenRecoveryCodesFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	hash := "original-password-hash"
	admin := Admin{Username: "admin", PasswordHash: hash, CreatedAt: now, UpdatedAt: now}
	if err := s.SaveAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`CREATE TRIGGER fail_recovery_codes BEFORE INSERT ON recovery_codes BEGIN SELECT RAISE(ABORT, 'recovery codes unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	admin.TOTPSecret, admin.TOTPEnabled, admin.UpdatedAt = "JBSWY3DPEHPK3PXP", true, now.Add(time.Minute)
	if err := s.SaveAdminSecurity(ctx, admin, []string{"code-hash"}, true, false, "admin.totp_enabled", "TOTP enabled"); err == nil {
		t.Fatal("TOTP mutation unexpectedly committed with a failing recovery-code insert")
	}
	got, err := s.GetAdmin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.TOTPEnabled || got.TOTPSecret != "" {
		t.Fatalf("TOTP state changed despite transaction rollback: %#v", got)
	}
	if count := countRows(t, s.DB, `SELECT COUNT(*) FROM recovery_codes WHERE used_at IS NULL`); count != 0 {
		t.Fatalf("recovery codes changed despite transaction rollback: %d", count)
	}
}

func TestSaveAdminSecurityRevokesSessionsOnSuccessfulTOTPChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	admin := Admin{Username: "admin", PasswordHash: "password-hash", CreatedAt: now, UpdatedAt: now}
	if err := s.SaveAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := createTestSession(ctx, s, LegacyAdminUserID, "session-hash", "csrf", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	admin.TOTPSecret, admin.TOTPEnabled, admin.UpdatedAt = "JBSWY3DPEHPK3PXP", true, now.Add(time.Minute)
	if err := s.SaveAdminSecurity(ctx, admin, []string{"code-hash"}, true, true, "admin.totp_enabled", "TOTP enabled"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, "session-hash"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session remained after TOTP change: %v", err)
	}
	if count := countRows(t, s.DB, `SELECT COUNT(*) FROM recovery_codes WHERE used_at IS NULL`); count != 1 {
		t.Fatalf("recovery code count = %d", count)
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT COUNT(*) FROM security_audit WHERE action=?`, "admin.totp_enabled")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal("audit count query returned no row")
	}
	var audits int
	if err := rows.Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("audit rows = %d, want one", audits)
	}
}

func TestStaleManagedDestinationIntentIsSkipped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	job, err := defaultTenant(s).CreateJob(ctx, testJob("stale-destination"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(s).CreateManagedNotification(ctx, "destination-c", "Test destination", "generic", []byte{1}, []byte{2}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(s).UpdateManagedNotification(ctx, "destination-c", 1, "Test destination", "generic", []byte{3}, []byte{4}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().UpdateRuntimeWithOutbox(ctx, job.ID, []string{"managed:destination-c:1"}, func(state *model.JobState) ([]model.Event, error) {
		return []model.Event{{Type: "alert", Job: job.Job.Name, CreatedAt: time.Now().UTC()}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE destination=?`, "managed:destination-c:1").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("stale managed destination was queued: %d", count)
	}
}

func TestBaselineActionsPersistNotificationIntent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	job, err := defaultTenant(s).CreateJob(ctx, testJob("baseline-actions"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(s).CreateManagedNotification(ctx, "baseline-destination", "Test destination", "generic", []byte{1}, []byte{2}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(s).ResetRuntimeWithOutbox(ctx, job.ID, job.Job.Name, []string{"managed:baseline-destination:1"}); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE destination=?`, "managed:baseline-destination:1").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("reset notification intent rows = %d, want 1", count)
	}
	scan := model.Scan{ID: "baseline-approval-scan", JobID: job.ID, Job: job.Job.Name, JobRevision: job.Revision, StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Status: "success", ConfigHash: job.Job.SecurityHash(), Snapshot: model.Snapshot{}}
	if err := s.System().SaveScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(s).ApproveRuntimeWithOutbox(ctx, job.ID, job.Job.Name, scan, []string{"managed:baseline-destination:1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE destination=?`, "managed:baseline-destination:1").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("approval notification intent rows = %d, want 2", count)
	}
}

func TestLeaseCanBeReleased(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	if err := s.System().AcquireLease(ctx, "one"); err != nil {
		t.Fatal(err)
	}
	if err := s.System().AcquireLease(ctx, "two"); err == nil {
		t.Fatal("second lease acquired")
	}
	if err := s.System().ReleaseLease(ctx, "one"); err != nil {
		t.Fatal(err)
	}
	if err := s.System().AcquireLease(ctx, "two"); err != nil {
		t.Fatal(err)
	}
}

func TestReclaimExpiredJobLeasesRecoversStaleScanLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	if err := s.System().AcquireJobLease(ctx, "job", "stale-scan", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE job_leases SET expires_at=? WHERE job=?`, now.Add(-time.Minute).Format(time.RFC3339Nano), "job"); err != nil {
		t.Fatal(err)
	}
	if released, err := s.System().ReclaimExpiredJobLeases(ctx, now); err != nil || released != 1 {
		t.Fatalf("released job leases = %d, error = %v", released, err)
	}
	if err := s.System().AcquireJobLease(ctx, "job", "new-scan", time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("job lease was not recoverable after reconciliation: %v", err)
	}
}

func TestReclaimExpiredJobLeasesLeavesLiveOwner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	if err := s.System().AcquireJobLease(ctx, "job", "cli-scan", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if reclaimed, err := s.System().ReclaimExpiredJobLeases(ctx, now); err != nil || reclaimed != 0 {
		t.Fatalf("reclaimed live job leases = %d, error = %v", reclaimed, err)
	}
	if err := s.System().AcquireJobLease(ctx, "job", "daemon-scan", now.Add(time.Hour)); !errors.Is(err, ErrJobBusy) {
		t.Fatalf("live CLI-shaped lease was not preserved, acquire error = %v", err)
	}
	if err := s.System().ReleaseJobLease(ctx, "job", "cli-scan"); err != nil {
		t.Fatal(err)
	}
}

func TestAcquireDaemonLeaseReclaimsOnlyPreviousDaemonJobs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	oldOwner := "old-host-123"
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO daemon_lease(id,owner,heartbeat) VALUES(1,?,?)`, oldOwner, now.Add(-3*time.Minute).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO job_leases(job,owner,expires_at) VALUES(?,?,?),(?,?,?)`, "managed", "daemon/"+oldOwner+"/scan-1", now.Add(time.Hour).Format(time.RFC3339Nano), "cli", "cli-scan", now.Add(time.Hour).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	reclaimed, err := s.System().AcquireDaemonLease(ctx, "new-host-456")
	if err != nil {
		t.Fatal(err)
	}
	if reclaimed != 1 {
		t.Fatalf("reclaimed daemon leases = %d, want 1", reclaimed)
	}
	var count int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_leases WHERE job=?`, "managed").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("previous daemon lease remains after takeover")
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_leases WHERE job=?`, "cli").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("CLI lease was reclaimed with daemon leases")
	}
	var owner string
	if err := s.DB.QueryRowContext(ctx, `SELECT owner FROM daemon_lease WHERE id=1`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if owner != "new-host-456" {
		t.Fatalf("daemon owner = %q, want replacement owner", owner)
	}
}

func TestAcquireDaemonLeaseDoesNotStealLiveDaemon(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now().UTC()
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO daemon_lease(id,owner,heartbeat) VALUES(1,?,?)`, "live-daemon", now.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO job_leases(job,owner,expires_at) VALUES(?,?,?)`, "managed", "daemon/live-daemon/scan-1", now.Add(time.Hour).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().AcquireDaemonLease(ctx, "replacement"); !errors.Is(err, ErrDaemonLeaseBusy) {
		t.Fatalf("live daemon takeover error = %v", err)
	}
	var count int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_leases WHERE job=?`, "managed").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("live daemon job lease was altered")
	}
}

func TestCheckDaemonLeaseBeforeStartup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	withLease := func(name string, heartbeat string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		s, err := openWithOptionsContext(ctx, path, openOptions{create: true, migrate: true, configureWAL: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.ExecContext(ctx, `INSERT INTO daemon_lease(id,owner,heartbeat) VALUES(1,'running-daemon',?)`, heartbeat); err != nil {
			s.Close()
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	now := time.Now().UTC()
	live := withLease("live.db", now.Format(time.RFC3339Nano))
	stale := withLease("stale.db", now.Add(-10*time.Minute).Format(time.RFC3339Nano))
	malformed := withLease("malformed.db", "not-a-time")
	unleased := filepath.Join(dir, "unleased.db")
	s, err := openWithOptionsContext(ctx, unleased, openOptions{create: true, migrate: true, configureWAL: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	noLeaseTable := filepath.Join(dir, "plain.db")
	raw, err := sql.Open("sqlite", noLeaseTable)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`PRAGMA journal_mode=WAL; CREATE TABLE unrelated (id INTEGER)`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.db")

	if err := CheckDaemonLeaseBeforeStartup(ctx, live); !errors.Is(err, ErrDaemonLeaseBusy) || !strings.Contains(err.Error(), "running-daemon") {
		t.Fatalf("live lease error = %v, want ErrDaemonLeaseBusy naming the owner", err)
	}
	for name, path := range map[string]string{"stale lease": stale, "no lease row": unleased, "no lease table": noLeaseTable, "missing database": missing, "memory": ":memory:"} {
		if err := CheckDaemonLeaseBeforeStartup(ctx, path); err != nil {
			t.Fatalf("%s: error = %v, want nil", name, err)
		}
	}
	if err := CheckDaemonLeaseBeforeStartup(ctx, malformed); err == nil || errors.Is(err, ErrDaemonLeaseBusy) {
		t.Fatalf("malformed lease error = %v, want a read error", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lease check created the missing database: %v", err)
	}
	for _, path := range []string{live, stale, malformed, unleased, noLeaseTable} {
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Stat(path + suffix); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("lease check left %s%s: %v", filepath.Base(path), suffix, err)
			}
		}
	}
}

func TestJobLeasePreventsConcurrentRunsAndExpires(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	if err := s.System().AcquireJobLease(ctx, "job", "one", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.System().AcquireJobLease(ctx, "job", "two", time.Now().Add(time.Hour)); !errors.Is(err, ErrJobBusy) {
		t.Fatalf("expected busy, got %v", err)
	}
	if _, err := s.DB.Exec(`UPDATE job_leases SET expires_at=?`, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := s.System().AcquireJobLease(ctx, "job", "two", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("expired lease not replaced: %v", err)
	}
}

func TestOutboxRetriesAndCompletes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	event := model.Event{Type: "test", Job: "job", CreatedAt: time.Now()}
	if err := s.System().QueueEvent(ctx, "destination", event); err != nil {
		t.Fatal(err)
	}
	due, err := s.System().DueDeliveries(ctx, 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("due %#v %v", due, err)
	}
	if err := s.System().DeliveryResult(ctx, due[0].ID, errors.New("failed")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE outbox SET next_at=?`, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	due, err = s.System().DueDeliveries(ctx, 10)
	if err != nil || len(due) != 1 || due[0].Attempts != 1 {
		t.Fatalf("retry %#v %v", due, err)
	}
	if err := s.System().DeliveryResult(ctx, due[0].ID, nil); err != nil {
		t.Fatal(err)
	}
	due, _ = s.System().DueDeliveries(ctx, 10)
	if len(due) != 0 {
		t.Fatal("sent delivery remained due")
	}
}

func TestOutboxClaimsAreExclusiveAndRequireOwner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	if err := s.System().QueueEvent(ctx, "destination", model.Event{Type: "claim", Job: "job", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	first, err := s.System().ClaimDueDeliveries(ctx, 10, "owner-one")
	if err != nil || len(first) != 1 || first[0].ClaimToken != "owner-one" {
		t.Fatalf("first claim %#v %v", first, err)
	}
	second, err := s.System().ClaimDueDeliveries(ctx, 10, "owner-two")
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 0 {
		t.Fatalf("active claim was handed to another owner: %#v", second)
	}
	if err := s.System().DeliveryResultClaim(ctx, first[0].ID, "wrong-owner", nil); !errors.Is(err, ErrDeliveryClaimLost) {
		t.Fatalf("wrong owner result = %v, want claim lost", err)
	}
	if err := s.System().DeliveryResultClaim(ctx, first[0].ID, first[0].ClaimToken, nil); err != nil {
		t.Fatal(err)
	}
	third, err := s.System().ClaimDueDeliveries(ctx, 10, "owner-three")
	if err != nil {
		t.Fatal(err)
	}
	if len(third) != 0 {
		t.Fatalf("completed delivery remained claimable: %#v", third)
	}
}

func TestReleaseDeliveryClaimsMakesRowsImmediatelyClaimable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	if err := s.System().QueueEvent(ctx, "destination", model.Event{Type: "claim-recovery", Job: "job", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.System().ClaimDueDeliveries(ctx, 1, "stale-owner")
	if err != nil || len(claimed) != 1 {
		t.Fatalf("initial claim %#v %v", claimed, err)
	}
	released, err := s.System().ReleaseDeliveryClaims(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if released != 1 {
		t.Fatalf("released claims = %d, want 1", released)
	}
	reclaimed, err := s.System().ClaimDueDeliveries(ctx, 1, "new-owner")
	if err != nil || len(reclaimed) != 1 || reclaimed[0].ClaimToken != "new-owner" {
		t.Fatalf("reclaimed %#v %v", reclaimed, err)
	}
}

func TestReleaseDeliveryClaimPreservesRetryBudgets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	if err := s.System().QueueEvent(ctx, "destination", model.Event{Type: "claim-release", Job: "job", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.System().ClaimDueDeliveries(ctx, 1, "owner")
	if err != nil || len(claimed) != 1 {
		t.Fatalf("initial claim %#v %v", claimed, err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE outbox SET attempts=2,deferrals=3 WHERE id=?`, claimed[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.System().ReleaseDeliveryClaim(ctx, claimed[0].ID, claimed[0].ClaimToken, time.Hour); err != nil {
		t.Fatal(err)
	}
	var attempts, deferrals, claims int
	if err := s.DB.QueryRowContext(ctx, `SELECT attempts,deferrals,CASE WHEN claim_token<>'' THEN 1 ELSE 0 END FROM outbox WHERE id=?`, claimed[0].ID).Scan(&attempts, &deferrals, &claims); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || deferrals != 3 || claims != 0 {
		t.Fatalf("released delivery state = attempts %d deferrals %d claims %d", attempts, deferrals, claims)
	}
	if due, err := s.System().ClaimDueDeliveries(ctx, 1, "early-retry"); err != nil || len(due) != 0 {
		t.Fatalf("delayed release was immediately claimable: %#v %v", due, err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE outbox SET next_at=? WHERE id=?`, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano), claimed[0].ID); err != nil {
		t.Fatal(err)
	}
	reclaimed, err := s.System().ClaimDueDeliveries(ctx, 1, "retry-owner")
	if err != nil || len(reclaimed) != 1 {
		t.Fatalf("released delivery was not retryable: %#v %v", reclaimed, err)
	}
	if err := s.System().ReleaseDeliveryClaim(ctx, reclaimed[0].ID, reclaimed[0].ClaimToken, 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		if _, err := s.DB.ExecContext(ctx, `UPDATE outbox SET next_at=? WHERE id=?`, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano), claimed[0].ID); err != nil {
			t.Fatal(err)
		}
		next, err := s.System().ClaimDueDeliveries(ctx, 1, fmt.Sprintf("cancel-owner-%d", i))
		if err != nil || len(next) != 1 {
			t.Fatalf("cancellation retry %d claim = %#v, %v", i+1, next, err)
		}
		if err := s.System().ReleaseDeliveryClaim(ctx, next[0].ID, next[0].ClaimToken, 0); err != nil {
			t.Fatalf("cancellation retry %d release: %v", i+1, err)
		}
	}
	var terminalAt string
	if err := s.DB.QueryRowContext(ctx, `SELECT terminal_at FROM outbox WHERE id=?`, claimed[0].ID).Scan(&terminalAt); err != nil {
		t.Fatal(err)
	}
	if terminalAt != "" {
		t.Fatalf("cancellation releases terminalized delivery at %q", terminalAt)
	}
}

func TestDeferredDeliveryDoesNotConsumeAttempts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	if _, err := defaultTenant(s).CreateManagedNotification(ctx, "destination", "Test destination", "generic", []byte{1}, []byte{2}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.System().QueueEvent(ctx, "managed:destination:1", model.Event{Type: "defer", Job: "job", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	due, err := s.System().ClaimDueDeliveries(ctx, 1, "owner")
	if err != nil || len(due) != 1 {
		t.Fatalf("claim %#v %v", due, err)
	}
	if err := s.System().DeferDelivery(ctx, due[0].ID, due[0].ClaimToken, "key unavailable", time.Minute); err != nil {
		t.Fatal(err)
	}
	var attempts int
	if err := s.DB.QueryRowContext(ctx, `SELECT attempts FROM outbox WHERE id=?`, due[0].ID).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 {
		t.Fatalf("deferred attempts = %d, want 0", attempts)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE outbox SET next_at=? WHERE id=?`, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano), due[0].ID); err != nil {
		t.Fatal(err)
	}
	if retry, err := s.System().ClaimDueDeliveries(ctx, 1, "retry-owner"); err != nil || len(retry) != 1 {
		t.Fatalf("deferred row was not retryable: %#v %v", retry, err)
	}
}

func TestPrunePreservesLegacyAndManagedBaselines(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	old := time.Now().UTC().Add(-48 * time.Hour)
	for _, id := range []string{"legacy-baseline", "managed-baseline", "discard"} {
		if err := s.System().SaveScan(ctx, model.Scan{ID: id, Job: "legacy", StartedAt: old, FinishedAt: old, Status: "success", Snapshot: model.Snapshot{}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.System().UpdateState(ctx, "legacy", func(state *model.JobState) ([]model.Event, error) {
		state.BaselineScanID = "legacy-baseline"
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	managed, err := defaultTenant(s).CreateJob(ctx, testJob("managed"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().UpdateRuntime(ctx, managed.ID, func(state *model.JobState) ([]model.Event, error) {
		state.BaselineScanID = "managed-baseline"
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().Prune(ctx, time.Now().UTC().Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"legacy-baseline", "managed-baseline"} {
		if _, err := defaultTenant(s).GetScan(ctx, id); err != nil {
			t.Fatalf("baseline scan %s was pruned: %v", id, err)
		}
	}
	if _, err := defaultTenant(s).GetScan(ctx, "discard"); err == nil {
		t.Fatal("unreferenced old scan was not pruned")
	}
}

func TestPrunePreservesLatestSuccessfulScanForArchivedJob(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	job, err := defaultTenant(s).CreateJob(ctx, testJob("archived-history"))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-72 * time.Hour)
	latest := old.Add(12 * time.Hour)
	newestAttempt := latest.Add(12 * time.Hour)
	for _, scan := range []model.Scan{
		{ID: "old-success", JobID: job.ID, JobRevision: job.Revision, Job: job.Job.Name, StartedAt: old, FinishedAt: old, Status: "success", ConfigHash: job.Job.SecurityHash()},
		{ID: "latest-success", JobID: job.ID, JobRevision: job.Revision, Job: job.Job.Name, StartedAt: latest, FinishedAt: latest, Status: "success", ConfigHash: job.Job.SecurityHash()},
		{ID: "newer-failed", JobID: job.ID, JobRevision: job.Revision, Job: job.Job.Name, StartedAt: newestAttempt, FinishedAt: newestAttempt, Status: "failed", ConfigHash: job.Job.SecurityHash()},
	} {
		if err := s.System().SaveScan(ctx, scan); err != nil {
			t.Fatal(err)
		}
	}
	if err := defaultTenant(s).SetJobArchived(ctx, job.ID, true); err != nil {
		t.Fatal(err)
	}
	stats, err := s.System().PruneWithStats(ctx, time.Now().UTC().Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if stats.Scans != 2 {
		t.Fatalf("pruned scans = %d, want the older success and newer failed attempt pruned: %#v", stats.Scans, stats)
	}
	if _, err := defaultTenant(s).GetScan(ctx, "latest-success"); err != nil {
		t.Fatalf("latest successful scan of archived job was removed: %v", err)
	}
	for _, id := range []string{"old-success", "newer-failed"} {
		if _, err := defaultTenant(s).GetScan(ctx, id); err == nil {
			t.Errorf("non-latest scan %s unexpectedly survived retention", id)
		}
	}
}

func TestPruneSkipsProtectedBatchEntriesAndContinuesToEligibleHistory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	old := time.Now().UTC().Add(-48 * time.Hour)
	oldText := old.Format(time.RFC3339Nano)
	const protectedCount = retentionBatchSize + 1
	for i := 0; i < protectedCount; i++ {
		id := fmt.Sprintf("protected-%04d", i)
		if _, err := s.DB.ExecContext(ctx, `INSERT INTO scans(id,job,started_at,finished_at,status,error,nmap_version,config_hash,snapshot_json) VALUES(?,?,?,?,?,?,?,?,?)`, id, "retention-protected", oldText, oldText, "success", "", "", "hash", []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.ExecContext(ctx, `INSERT INTO job_states(job,state_json,updated_at) VALUES(?,?,?)`, "protected-"+fmt.Sprintf("%04d", i), []byte(`{"baseline_scan_id":"`+id+`"}`), oldText); err != nil {
			t.Fatal(err)
		}
	}
	eligibleID := "zz-eligible-after-protected-batch"
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO scans(id,job,started_at,finished_at,status,error,nmap_version,config_hash,snapshot_json) VALUES(?,?,?,?,?,?,?,?,?)`, eligibleID, "retention-eligible", oldText, oldText, "failed", "scan failed", "", "hash", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	stats, err := s.System().PruneWithStats(ctx, old.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if stats.Scans != 1 {
		t.Fatalf("pruned scans = %d, want one eligible scan: %#v", stats.Scans, stats)
	}
	if _, err := defaultTenant(s).GetScan(ctx, eligibleID); err == nil {
		t.Fatal("eligible scan after protected batch was not pruned")
	}
	for i := 0; i < protectedCount; i++ {
		id := fmt.Sprintf("protected-%04d", i)
		if _, err := defaultTenant(s).GetScan(ctx, id); err != nil {
			t.Fatalf("protected scan %s was pruned: %v", id, err)
		}
	}
}

func TestPrunePreservesScansReferencedByOpenIncidents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	job, err := defaultTenant(s).CreateJob(ctx, testJob("incident-retention"))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := s.System().SaveScan(ctx, model.Scan{ID: "incident-retained", JobID: job.ID, JobRevision: job.Revision, Job: job.Job.Name, StartedAt: old, FinishedAt: old, Status: "success", ConfigHash: job.Job.SecurityHash(), Snapshot: model.Snapshot{}}); err != nil {
		t.Fatal(err)
	}
	newer := old.Add(12 * time.Hour)
	if err := s.System().SaveScan(ctx, model.Scan{ID: "latest-success", JobID: job.ID, JobRevision: job.Revision, Job: job.Job.Name, StartedAt: newer, FinishedAt: newer, Status: "success", ConfigHash: job.Job.SecurityHash(), Snapshot: model.Snapshot{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().UpdateRuntime(ctx, job.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Incidents["port|198.51.100.10|tcp|443"] = model.Incident{
			Change:     model.Change{Key: "port|198.51.100.10|tcp|443", Kind: "port", Target: "198.51.100.10", Protocol: "tcp", Port: 443, New: "open"},
			ScanID:     "incident-retained",
			OpenedAt:   old,
			LastSeenAt: old,
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	stats, err := s.System().PruneWithStats(ctx, time.Now().UTC().Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if stats.Scans != 0 {
		t.Fatalf("open-incident scan was pruned: %#v", stats)
	}
	if _, err := defaultTenant(s).GetScan(ctx, "incident-retained"); err != nil {
		t.Fatalf("scan referenced by open incident was removed: %v", err)
	}
	if _, err := s.System().UpdateRuntime(ctx, job.ID, func(state *model.JobState) ([]model.Event, error) {
		delete(state.Incidents, "port|198.51.100.10|tcp|443")
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	stats, err = s.System().PruneWithStats(ctx, time.Now().UTC().Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if stats.Scans != 1 {
		t.Fatalf("pruned scans after incident recovery = %d, want only the scan no longer referenced pruned", stats.Scans)
	}
	if _, err := defaultTenant(s).GetScan(ctx, "incident-retained"); err == nil {
		t.Fatal("scan without an open incident reference was not pruned")
	}
	if _, err := defaultTenant(s).GetScan(ctx, "latest-success"); err != nil {
		t.Fatalf("latest successful scan was removed: %v", err)
	}
}

func TestPrunePreservesLatestSuccessfulHostProjection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	job, err := defaultTenant(s).CreateJob(ctx, testJob("projection-repair"))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour)
	newer := old.Add(12 * time.Hour)
	host := model.HostObservation{Address: "198.51.100.77", AddressFamily: "IPv4", Status: "up", Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "443", ScannedPortCount: 1, Ports: []model.PortObservation{{Port: 443, State: "open"}}}}}
	if err := s.System().SaveScan(ctx, model.Scan{ID: "projection-baseline", JobID: job.ID, JobRevision: job.Revision, Job: job.Job.Name, StartedAt: old, FinishedAt: old, Status: "success", ConfigHash: job.Job.SecurityHash(), Snapshot: model.Snapshot{Hosts: []model.HostObservation{host}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().UpdateRuntime(ctx, job.ID, func(state *model.JobState) ([]model.Event, error) {
		state.BaselineScanID = "projection-baseline"
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	host.Protocols[0].Ports[0].State = "closed"
	if err := s.System().SaveScan(ctx, model.Scan{ID: "projection-newer", JobID: job.ID, JobRevision: job.Revision, Job: job.Job.Name, StartedAt: newer, FinishedAt: newer, Status: "success", ConfigHash: job.Job.SecurityHash(), Snapshot: model.Snapshot{Hosts: []model.HostObservation{host}}}); err != nil {
		t.Fatal(err)
	}
	if stats, err := s.System().PruneWithStats(ctx, time.Now().UTC().Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	} else if stats.Scans != 0 {
		t.Fatalf("pruned scans = %d, want baseline and latest successful result both protected", stats.Scans)
	}
	page, err := defaultTenant(s).ListLatestScanHostsPage(ctx, "198.51.100.77", "", nil, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ScanID != "projection-newer" {
		t.Fatalf("repaired projection = %#v (total %d)", page.Items, page.Total)
	}
}

func TestPruneRepairsDanglingLatestHostProjectionWithoutScanDeletions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	defer s.Close()
	// A projection row must belong to an existing scan, so the row is
	// written first and its scan removed afterwards.
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO scans(id,job,started_at,finished_at,status,config_hash,snapshot_json) VALUES(?,?,?,?,'success','hash','{}')`, []any{"missing-scan", "legacy", stamp, stamp}},
		{`INSERT INTO latest_scan_hosts(tenant_id,address,scan_id,job_id,job,finished_at,host_json) VALUES(?,?,?,?,?,?,?)`, []any{DefaultTenantID, "198.51.100.88", "missing-scan", "missing-job", "legacy", stamp, []byte(`{"address":"198.51.100.88"}`)}},
		{`DELETE FROM scans WHERE id=?`, []any{"missing-scan"}},
	} {
		if _, err := s.DB.ExecContext(ctx, statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	stats, err := s.System().PruneWithStats(ctx, time.Now().UTC().Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if stats.Scans != 0 {
		t.Fatalf("unexpected scan deletions while repairing dangling projection: %#v", stats)
	}
	var count int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM latest_scan_hosts WHERE address=?`, "198.51.100.88").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("dangling latest-host row survived retention repair: %d", count)
	}
}

func TestPruneRetentionClassesAndAuditPolicy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	old := time.Now().UTC().Add(-48 * time.Hour)
	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	oldText := old.Format(time.RFC3339Nano)

	job, err := defaultTenant(s).CreateJob(ctx, testJob("retention"))
	if err != nil {
		t.Fatal(err)
	}
	if err := defaultTenant(s).SetJobEnabledWithRevision(ctx, job.ID, false, job.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE job_revisions SET created_at=? WHERE job_id=? AND revision=1`, oldText, job.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := s.DB.ExecContext(ctx, `INSERT INTO events(type,job,payload_json,created_at) VALUES(?,?,?,?)`, "old-event", "retention", []byte(`{}`), oldText); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO security_audit(action,detail,created_at) VALUES(?,?,?)`, "old-audit", "keep", oldText); err != nil {
		t.Fatal(err)
	}
	if err := s.System().QueueEvent(ctx, "sent", model.Event{Type: "sent", Job: "retention", CreatedAt: old}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE outbox SET sent_at=? WHERE destination=?`, oldText, "sent"); err != nil {
		t.Fatal(err)
	}
	if err := s.System().QueueEvent(ctx, "failed", model.Event{Type: "failed", Job: "retention", CreatedAt: old}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE outbox SET attempts=?,next_at=? WHERE destination=?`, deliveryMaxAttempts, oldText, "failed"); err != nil {
		t.Fatal(err)
	}
	if err := s.System().QueueEvent(ctx, "pending", model.Event{Type: "pending", Job: "retention", CreatedAt: old}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE outbox SET next_at=? WHERE destination=?`, oldText, "pending"); err != nil {
		t.Fatal(err)
	}

	stats, err := s.System().PruneWithStats(ctx, cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Events != 1 || stats.SentOutbox != 1 || stats.FailedOutbox != 1 || stats.Revisions != 1 {
		t.Fatalf("unexpected prune stats: %#v", stats)
	}
	var count int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE destination=?`, "pending").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("pending delivery was pruned")
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_audit WHERE action=?`, "old-audit").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("security audit record was pruned")
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_revisions WHERE job_id=?`, job.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("current job revision was pruned; rows=%d", count)
	}
}

func TestPruneRemovesRDAPEntriesOutsideStaleWindow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	defer s.Close()

	now := time.Now().UTC()
	if err := s.PutRDAPCache(ctx, RDAPCacheEntry{
		Address:    "198.51.100.42",
		Payload:    []byte(`{"status":"success"}`),
		FetchedAt:  now.Add(-8 * 24 * time.Hour),
		ExpiresAt:  now.Add(-7 * 24 * time.Hour),
		StaleUntil: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	stats, err := s.System().PruneWithStats(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if stats.RDAPCache != 1 {
		t.Fatalf("RDAP prune stats = %#v, want one removed row", stats)
	}
	if _, err := s.GetRDAPCache(ctx, "198.51.100.42"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired RDAP cache row remains: %v", err)
	}
}

func TestPruneRetainsRevisionsReferencedByScans(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	job, err := defaultTenant(s).CreateJob(ctx, testJob("revision-reference"))
	if err != nil {
		t.Fatal(err)
	}
	if err := defaultTenant(s).SetJobEnabledWithRevision(ctx, job.ID, false, job.Revision); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339Nano)
	if _, err := s.DB.ExecContext(ctx, `UPDATE job_revisions SET created_at=? WHERE job_id=? AND revision=1`, old, job.ID); err != nil {
		t.Fatal(err)
	}
	scan := model.Scan{ID: "retained-revision-scan", JobID: job.ID, Job: job.Job.Name, JobRevision: 1, StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Status: "success", ConfigHash: job.Job.SecurityHash(), Snapshot: model.Snapshot{}}
	if err := s.System().SaveScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	stats, err := s.System().PruneWithStats(ctx, time.Now().UTC().Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if stats.Revisions != 0 {
		t.Fatalf("referenced revision was pruned: %#v", stats)
	}
	var count int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_revisions WHERE job_id=? AND revision=1`, job.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("revision referenced by retained scan was removed")
	}
}

func TestHistoryPagesHaveStableMetadataAndOrdering(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("paged"))
	if err != nil {
		t.Fatal(err)
	}
	when := time.Now().UTC()
	for i := 0; i < 3; i++ {
		if err := s.System().SaveScan(ctx, model.Scan{ID: string(rune('a' + i)), JobID: record.ID, JobRevision: 1, Job: record.Job.Name, StartedAt: when, FinishedAt: when, Status: "success", Snapshot: model.Snapshot{}}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
			return []model.Event{{Type: "page", Job: record.Job.Name, CreatedAt: when}}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	page, err := defaultTenant(s).ListJobScansPage(ctx, record.ID, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || len(page.Items) != 2 || page.Items[0].ID != "b" || page.Items[1].ID != "a" {
		t.Fatalf("unexpected scan page: total=%d items=%#v", page.Total, page.Items)
	}
	summaryPage, err := defaultTenant(s).ListJobScanSummariesPage(ctx, record.ID, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if summaryPage.Total != 3 || len(summaryPage.Items) != 2 || summaryPage.Items[0].ID != "b" || summaryPage.Items[1].ID != "a" {
		t.Fatalf("unexpected scan summary page: total=%d items=%#v", summaryPage.Total, summaryPage.Items)
	}
	rawSummary, err := json.Marshal(summaryPage.Items[0])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawSummary, []byte(`"snapshot"`)) {
		t.Fatal("scan summary unexpectedly contains a snapshot")
	}
	events, err := defaultTenant(s).ListJobEventsPage(ctx, record.ID, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if events.Total != 3 || len(events.Items) != 2 {
		t.Fatalf("unexpected event page: total=%d items=%#v", events.Total, events.Items)
	}
}

func TestRDAPCacheNormalizesAddresses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)
	if err := s.PutRDAPCache(ctx, RDAPCacheEntry{
		Address: "2001:0db8:0:0:0:0:0:1", Payload: []byte(`{"network_name":"example"}`),
		FetchedAt: now, ExpiresAt: now.Add(24 * time.Hour), StaleUntil: now.Add(8 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	entry, err := s.GetRDAPCache(ctx, "2001:db8::1")
	if err != nil || entry.Address != "2001:db8::1" || string(entry.Payload) != `{"network_name":"example"}` {
		t.Fatalf("normalized cache entry = %#v, err=%v", entry, err)
	}
	if err := s.PutRDAPCache(ctx, RDAPCacheEntry{Address: "not-an-ip", Payload: []byte(`{}`), FetchedAt: now, ExpiresAt: now, StaleUntil: now}); err == nil {
		t.Fatal("invalid RDAP address was accepted")
	}
}
