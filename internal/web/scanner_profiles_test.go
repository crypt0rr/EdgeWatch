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

// A tuning setting that a job request leaves out keeps the value of the
// scanner profile, not EdgeWatch's own default for it.
func TestJobKeepsTheProfileValueOfASettingThatItLeavesOut(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	operator := admin
	operator.Role = store.RoleOperator
	tenant := defaultTenant(db)
	// Every value differs from EdgeWatch's default, and the range of the rate
	// does not hold the default of 1000.
	own := config.NaabuOptions{ScanType: "syn", Rate: 300, Workers: 40, Retries: 0, RetriesSet: true, TimeoutMS: 2000, WarmUpSeconds: 0, WarmUpSecondsSet: true, Verify: false, VerifySet: true, AddressBatchSize: 8}
	definition := config.ScannerProfile{
		Engine: config.EngineNaabuNmap, Naabu: own,
		OperatorAdjustable: []string{"scan_type", "verify", "rate", "workers", "retries", "timeout_ms", "warm_up_seconds", "address_batch_size"},
		OperatorBounds:     map[string]config.NumericBound{"rate": {Min: 100, Max: 500}, "workers": {Min: 1, Max: 100}, "retries": {Min: 0, Max: 5}, "timeout_ms": {Min: 100, Max: 5000}, "warm_up_seconds": {Min: 0, Max: 10}, "address_batch_size": {Min: 1, Max: 64}},
	}
	profile, err := tenant.CreateScannerProfile(ctx, "Own values", "", definition, "admin")
	if err != nil {
		t.Fatal(err)
	}
	payload := func(profileID, tcp, rest string) string {
		return fmt.Sprintf(`{"name":"Left out","schedule":"0 * * * *","timezone":"UTC","targets":["192.0.2.10"],"tcp":{"ports":"1-65535","mode":"connect","profile_id":%q%s},"timeout":"1h","timing":"balanced","baseline_samples":2,"change_confirmations":1,"max_expanded_hosts":256%s}`, profileID, tcp, rest)
	}
	prepare := func(body string) (config.Job, bool, *httptest.ResponseRecorder) {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/jobs", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		job, _, ok := server.prepareNewJob(response, request, operator, tenant)
		return job, ok, response
	}
	values := func(options config.NaabuOptions) string {
		raw, err := json.Marshal(options)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	changed := func(change func(*config.NaabuOptions)) config.NaabuOptions {
		options := own
		change(&options)
		return options
	}
	for _, test := range []struct {
		name, tcp string
		want      config.NaabuOptions
	}{
		{"profile only", ``, own},
		{"no tuning", `,"engine":"naabu_nmap"`, own},
		{"empty tuning", `,"engine":"naabu_nmap","naabu":{}`, own},
		{"null", `,"engine":"naabu_nmap","naabu":{"rate":null,"verify":null}`, own},
		{"one number", `,"engine":"naabu_nmap","naabu":{"workers":25}`, changed(func(o *config.NaabuOptions) { o.Workers = 25 })},
		{"the other settings", `,"engine":"naabu_nmap","naabu":{"scan_type":"connect","verify":true,"rate":200}`, changed(func(o *config.NaabuOptions) { o.ScanType, o.Verify, o.Rate = "connect", true, 200 })},
	} {
		job, ok, response := prepare(payload(profile.ID, test.tcp, ""))
		if !ok {
			t.Errorf("%s: new job = %d %s", test.name, response.Code, response.Body.String())
			continue
		}
		if got := values(*job.TCP.Naabu); got != values(test.want) {
			t.Errorf("%s: new job has %s, want %s", test.name, got, values(test.want))
		}
	}

	// Clearing a setting of an existing job goes back to the revision that the
	// job is pinned to.
	job, ok, response := prepare(payload(profile.ID, `,"engine":"naabu_nmap","naabu":{"rate":200}`, ""))
	if !ok {
		t.Fatalf("new job = %d %s", response.Code, response.Body.String())
	}
	record, err := tenant.CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	newer := definition
	newer.Naabu.Rate = 450
	if _, err := tenant.UpdateScannerProfile(ctx, profile.ID, 1, "Own values", "", newer, "admin"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPut, "/api/v1/jobs/"+record.ID, strings.NewReader(payload(profile.ID, `,"engine":"naabu_nmap","profile_revision":1,"naabu":{"workers":25}`, fmt.Sprintf(`,"revision":%d`, record.Revision))))
	request.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	server.jobRoute(updated, request, operator, tenant, record.ID)
	if updated.Code != http.StatusOK {
		t.Fatalf("update = %d %s", updated.Code, updated.Body.String())
	}
	saved, err := tenant.GetJob(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := values(*saved.Job.TCP.Naabu), values(changed(func(o *config.NaabuOptions) { o.Workers = 25 })); saved.Job.TCP.ProfileRevision != 1 || got != want {
		t.Errorf("updated job has revision %d and %s, want revision 1 and %s", saved.Job.TCP.ProfileRevision, got, want)
	}
}

// The range of a setting holds for the value of the profile too, so a job
// that does not set its own value is refused when that one is outside it.
func TestJobNeedsItsOwnValueWhenTheProfileValueIsOutsideTheRange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	tenant := defaultTenant(db)
	definition := config.BuiltinNaabuProfile()
	definition.Naabu.Rate = 5000
	definition.OperatorAdjustable = []string{"rate"}
	definition.OperatorBounds = map[string]config.NumericBound{"rate": {Min: 100, Max: 2000}}
	profile, err := tenant.CreateScannerProfile(ctx, "Outside", "", definition, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	const plain = "naabu rate must be between 100 and 2000"
	const explained = plain + "; the scanner profile's own value, 5000, is outside this range, so the job must set its own"
	for _, test := range []struct {
		naabu *config.NaabuOptions
		want  string
	}{
		{nil, explained},
		{&config.NaabuOptions{Workers: 30}, explained},
		{&config.NaabuOptions{Rate: 5000}, explained},
		{&config.NaabuOptions{Rate: 2001}, plain},
		{&config.NaabuOptions{Rate: 2000}, ""},
	} {
		job := config.Job{TCP: &config.Protocol{ProfileID: profile.ID, Naabu: test.naabu}}
		err := server.applySelectedScannerProfile(ctx, tenant, &job, false, false)
		if test.want == "" {
			if err != nil || job.TCP.Naabu.Rate != test.naabu.Rate {
				t.Errorf("tuning %+v = %v with %+v", test.naabu, err, job.TCP.Naabu)
			}
			continue
		}
		var invalid *config.FieldValidationError
		if err == nil || err.Error() != test.want || !errors.As(err, &invalid) || invalid.Field != "rate" {
			t.Errorf("tuning %+v = %v, want %q for the rate", test.naabu, err, test.want)
		}
	}
}
