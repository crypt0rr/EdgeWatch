package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/auth"
	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/store"
)

func TestOperatorCannotSelectSupersededScannerProfileRevision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	profile, err := defaultTenant(db).CreateScannerProfile(ctx, "Revision guard", "", config.ScannerProfile{Engine: config.EngineNmap}, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(db).UpdateScannerProfile(ctx, profile.ID, profile.Revision, profile.Name, "current", config.ScannerProfile{Engine: config.EngineNmap, Description: "current"}, admin.Username); err != nil {
		t.Fatal(err)
	}

	operator := admin
	operator.Role = store.RoleOperator
	historical := &config.Job{TCP: &config.Protocol{ProfileID: profile.ID, ProfileRevision: 1}}
	if err := server.applySelectedScannerProfile(ctx, defaultTenantStore(server), historical, false, auth.HasPermission(operator, auth.PermissionScannerProfilesManage)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("operator historical profile selection error = %v, want conflict", err)
	}

	current := &config.Job{TCP: &config.Protocol{ProfileID: profile.ID, ProfileRevision: 2}}
	if err := server.applySelectedScannerProfile(ctx, defaultTenantStore(server), current, false, true); err != nil {
		t.Fatalf("administrator current profile selection: %v", err)
	}
	if current.TCP.ProfileRevision != 2 || current.TCP.Engine != config.EngineNmap {
		t.Fatalf("current profile selection = %#v", current.TCP)
	}

	// The administrator-only capability is what allows an intentional rollback;
	// the operator session above must not be able to use the same revision.
	rollback := &config.Job{TCP: &config.Protocol{ProfileID: profile.ID, ProfileRevision: 1}}
	if err := server.applySelectedScannerProfile(ctx, defaultTenantStore(server), rollback, false, auth.HasPermission(admin, auth.PermissionScannerProfilesManage)); err != nil {
		t.Fatalf("administrator rollback selection: %v", err)
	}
}

func TestScannerProfileMutationsMapAuditUnavailableToServiceUnavailable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	profile, err := defaultTenant(db).CreateScannerProfile(ctx, "Audit guarded", "", config.ScannerProfile{Engine: config.EngineNmap}, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.ExecContext(ctx, `CREATE TRIGGER fail_scanner_profile_audit BEFORE INSERT ON security_audit BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.DB.ExecContext(ctx, `DROP TRIGGER fail_scanner_profile_audit`) })

	call := func(method, rest, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "/api/v1/scanner-profiles/"+rest, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		server.scannerProfilesRoute(recorder, request, admin, defaultTenantStore(server), rest)
		return recorder
	}
	assertAuditUnavailable := func(name string, recorder *httptest.ResponseRecorder) {
		t.Helper()
		if recorder.Code != http.StatusServiceUnavailable || !strings.Contains(recorder.Body.String(), `"code":"audit_unavailable"`) {
			t.Fatalf("%s response = %d %s", name, recorder.Code, recorder.Body.String())
		}
	}

	assertAuditUnavailable("create", call(http.MethodPost, "", `{"name":"new profile","engine":"nmap","password":"administrator password"}`))
	assertAuditUnavailable("update", call(http.MethodPut, profile.ID, `{"name":"updated profile","engine":"nmap","password":"administrator password","revision":1}`))
	assertAuditUnavailable("archive", call(http.MethodDelete, profile.ID, `{"password":"administrator password","revision":1}`))
}

// A job keeps the revision it pins when the profile changes: its next save is
// checked against that revision, which the revisions route lists with its
// adjustable fields and ranges, so that the job editor can show them.
func TestJobTuningFollowsThePinnedScannerProfileRevision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	operator := admin
	operator.Role = store.RoleOperator
	tenant := defaultTenant(db)
	fixed := config.BuiltinNaabuProfile()
	tunable := config.BuiltinNaabuProfile()
	tunable.OperatorAdjustable = []string{"rate"}
	tunable.OperatorBounds = map[string]config.NumericBound{"rate": {Min: 100, Max: 2000}}

	for _, test := range []struct {
		name            string
		pinned, current config.ScannerProfile
		wantRate        int
	}{
		{"fixed first", fixed, tunable, 1000},
		{"adjustable first", tunable, fixed, 200},
	} {
		profile, err := tenant.CreateScannerProfile(ctx, test.name, "", test.pinned, "admin")
		if err != nil {
			t.Fatal(err)
		}
		job := config.NormalizeJob(config.Job{Name: test.name, Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.10"}, TCP: &config.Protocol{Mode: "connect", ProfileID: profile.ID}})
		if err := server.applySelectedScannerProfile(ctx, tenant, &job, false, false); err != nil {
			t.Fatal(err)
		}
		record, err := tenant.CreateJob(ctx, job)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tenant.UpdateScannerProfile(ctx, profile.ID, 1, test.name, "", test.current, "admin"); err != nil {
			t.Fatal(err)
		}

		listed := scannerProfileRequest(server, operator, http.MethodGet, profile.ID+"/revisions", "")
		var revisions struct {
			Revisions []struct {
				Revision   int64                 `json:"revision"`
				Definition config.ScannerProfile `json:"definition"`
			} `json:"revisions"`
		}
		if err := json.Unmarshal(listed.Body.Bytes(), &revisions); err != nil || listed.Code != http.StatusOK || len(revisions.Revisions) != 2 {
			t.Fatalf("%s: revisions for an operator = %d %s, %v", test.name, listed.Code, listed.Body.String(), err)
		}
		if first := revisions.Revisions[1]; first.Revision != 1 || len(first.Definition.OperatorAdjustable) != len(test.pinned.OperatorAdjustable) || first.Definition.OperatorBounds["rate"] != test.pinned.OperatorBounds["rate"] {
			t.Fatalf("%s: listed revision 1 = %+v", test.name, first)
		}

		body := fmt.Sprintf(`{"name":%q,"schedule":"0 * * * *","timezone":"UTC","targets":["192.0.2.10"],"tcp":{"ports":"1-65535","mode":"connect","engine":"naabu_nmap","profile_id":%q,"profile_revision":1,"naabu":{"rate":200}},"timeout":"1h","timing":"balanced","baseline_samples":2,"change_confirmations":1,"max_expanded_hosts":256,"revision":%d,"confirm_rebaseline":true}`, test.name, profile.ID, record.Revision)
		request := httptest.NewRequest(http.MethodPut, "/api/v1/jobs/"+record.ID, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		server.jobRoute(response, request, operator, defaultTenantStore(server), record.ID)
		if response.Code != http.StatusOK {
			t.Fatalf("%s: update = %d %s", test.name, response.Code, response.Body.String())
		}
		saved, err := tenant.GetJob(ctx, record.ID)
		if err != nil {
			t.Fatal(err)
		}
		if saved.Job.TCP.ProfileRevision != 1 || saved.Job.TCP.Naabu.Rate != test.wantRate {
			t.Errorf("%s: saved revision %d with rate %d, want revision 1 with rate %d", test.name, saved.Job.TCP.ProfileRevision, saved.Job.TCP.Naabu.Rate, test.wantRate)
		}
	}
}

// A job pinned to a revision with a tuning value that new profiles refuse can
// still be edited, and keeps the value.
func TestJobPinnedToRefusedTuningCanStillBeSaved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, _ := newUsersTestServer(t)
	tenant := defaultTenant(db)
	tuning := func(timeout string) config.ScannerProfile {
		return config.ScannerProfile{Engine: config.EngineNmap, NmapArgs: []string{config.PlaceholderAddress, config.PlaceholderPorts, config.PlaceholderStructuredOutput, "--host-timeout", timeout}}
	}
	profile, err := tenant.CreateScannerProfile(ctx, "Stored before the check", "", tuning("9999"), "admin")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(config.NormalizeScannerProfile(tuning("10800")))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{`UPDATE scanner_profiles SET definition_json=? WHERE id=?`, `UPDATE scanner_profile_revisions SET definition_json=? WHERE profile_id=?`} {
		if _, err := db.DB.ExecContext(ctx, statement, raw, profile.ID); err != nil {
			t.Fatal(err)
		}
	}
	job := config.NormalizeJob(config.Job{Name: "pinned", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.10"}, TCP: &config.Protocol{Ports: "443", Mode: "connect", ProfileID: profile.ID, ProfileRevision: 1}})
	if err := server.applySelectedScannerProfile(ctx, tenant, &job, true, true); err != nil {
		t.Fatalf("resolving the pinned revision = %v", err)
	}
	if _, err := tenant.CreateJob(ctx, job); err != nil {
		t.Fatalf("saving the job = %v", err)
	}
	if args := strings.Join(job.TCP.NmapArgs, " "); !strings.HasSuffix(args, "--host-timeout 10800") {
		t.Fatalf("arguments of the job = %q", args)
	}
}
