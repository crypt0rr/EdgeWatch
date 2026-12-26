package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("443, 1-3,2")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{1, 2, 3, 443}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for _, value := range []string{"", "0", "65536", "5-2", "ssh", "1-2-3"} {
		if _, err := ParsePorts(value); err == nil {
			t.Errorf("expected %q to fail", value)
		}
	}
}

func TestLoadDefaultsAndStrictFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `database: ` + filepath.Join(dir, "db.sqlite") + `
retention: 90d
jobs:
  - name: public
    schedule: "0 */6 * * *"
    targets: ["192.0.2.1", "example.com"]
    tcp:
      ports: "1-65535"
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Version != 1 {
		t.Fatalf("version default %d", cfg.Version)
	}
	if cfg.Web.Listen != "127.0.0.1:8080" {
		t.Fatalf("web listener default %q", cfg.Web.Listen)
	}
	if !cfg.RDAPEnabled() || cfg.Enrichment.RDAP.Enabled == nil {
		t.Fatal("RDAP omission did not default to enabled")
	}
	if !cfg.UpdatesEnabled() || cfg.Updates.Enabled == nil {
		t.Fatal("updates omission did not default to enabled")
	}
	if cfg.Retention.Value() != 90*24*time.Hour {
		t.Fatalf("retention %s", cfg.Retention.Value())
	}
	if cfg.Scheduler.MaxProbeCount != DefaultMaxProbeCount {
		t.Fatalf("probe budget default %d", cfg.Scheduler.MaxProbeCount)
	}
	if cfg.Scheduler.MaxNaabuProbeCount != DefaultNaabuMaxProbeCount {
		t.Fatalf("Naabu probe budget default %d", cfg.Scheduler.MaxNaabuProbeCount)
	}
	if cfg.Scanner.Sandbox != ScannerSandboxAuto || cfg.Scanner.Landlock != ScannerSandboxAuto || cfg.Notifications.Sandbox != ScannerSandboxAuto {
		t.Fatalf("sandbox defaults = %q, Landlock %q, notifications %q", cfg.Scanner.Sandbox, cfg.Scanner.Landlock, cfg.Notifications.Sandbox)
	}
	if cfg.LogLevel() != "info" || cfg.Log.Level != "info" {
		t.Fatalf("log level default = %q", cfg.Log.Level)
	}
	if !reflect.DeepEqual(cfg.Scanner.TargetExclusions, DefaultTargetExclusions()) {
		t.Fatalf("scanner target exclusions default %#v", cfg.Scanner.TargetExclusions)
	}
	allowLocal := strings.Replace(yaml, "retention: 90d", "retention: 90d\nscanner:\n  target_exclusions: []", 1)
	if err := os.WriteFile(path, []byte(allowLocal), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil || cfg.Scanner.TargetExclusions == nil || len(cfg.Scanner.TargetExclusions) != 0 {
		t.Fatalf("explicit empty scanner exclusion override = %#v, error = %v", cfg.Scanner.TargetExclusions, err)
	}
	if cfg.Jobs[0].Baseline.Samples != 1 || !cfg.Jobs[0].AssumesAlive() || cfg.Jobs[0].RunsOnStart() || cfg.Jobs[0].RunOnStart == nil || cfg.Jobs[0].AssumeAlive == nil {
		t.Fatal("defaults not applied")
	}
	if err := os.WriteFile(path, []byte(strings.Replace(yaml, "tcp:", "assume_alive: false\n    tcp:", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Jobs[0].AssumesAlive() {
		t.Fatal("explicit assume_alive=false was not applied")
	}
	logDebug := strings.Replace(yaml, "retention: 90d", "retention: 90d\nlog:\n  level: debug", 1)
	if err := os.WriteFile(path, []byte(logDebug), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("explicit debug log level was rejected: %v", err)
	}
	if cfg.LogLevel() != "debug" {
		t.Fatalf("explicit debug log level = %q", cfg.Log.Level)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(yaml, "retention: 90d", "retention: 90d\nupdates:\n  enabled: false", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil || cfg.UpdatesEnabled() {
		t.Fatalf("explicit update check disable was not applied: %v", err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(yaml, "retention: 90d", "retention: 90d\nenrichment:\n  rdap:\n    enabled: false", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil || cfg.RDAPEnabled() {
		t.Fatalf("explicit RDAP disable was not applied: %v", err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(yaml, "tcp:", "unknown: true\n    tcp:", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("unknown field accepted")
	}
	zeroLimits := strings.Replace(yaml, "retention: 90d", "retention: 90d\nscheduler:\n  max_concurrent_scans: 0\n  max_probe_count: 0\n  max_naabu_probe_count: 0", 1)
	if err := os.WriteFile(path, []byte(zeroLimits), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "max_concurrent_scans") {
		t.Fatalf("explicit zero scheduler limit was silently defaulted: %v", err)
	}
	withoutRetention := strings.Replace(yaml, "retention: 90d\n", "", 1)
	if err := os.WriteFile(path, []byte(withoutRetention), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil || cfg.Version != 1 || cfg.Retention.Value() != 90*24*time.Hour {
		t.Fatalf("omitted retention/version defaults = %#v, error = %v", cfg, err)
	}
	explicitZeroRetention := strings.Replace(yaml, "retention: 90d", "retention: 0s", 1)
	if err := os.WriteFile(path, []byte(explicitZeroRetention), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "retention") {
		t.Fatalf("explicit zero retention was silently defaulted: %v", err)
	}
}

func TestTargetExclusionsRejectUnsafeTargetsByDefaultAndAllowExplicitOverride(t *testing.T) {
	for _, target := range []string{"127.0.0.1", "169.254.169.254", "::1", "fe80::1", "127.0.0.0/24"} {
		job := NormalizeJob(Job{Name: "blocked", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{target}, TCP: &Protocol{Ports: "1", Mode: "connect"}})
		if err := ValidateJobWithTargetExclusions(job, DefaultTargetExclusions()); err == nil || !strings.Contains(err.Error(), "excluded") && !strings.Contains(err.Error(), "overlaps") {
			t.Fatalf("unsafe target %q was accepted: %v", target, err)
		}
	}
	allowed := NormalizeJob(Job{Name: "allowed", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &Protocol{Ports: "1", Mode: "connect"}})
	if err := ValidateJobWithTargetExclusions(allowed, []string{}); err != nil {
		t.Fatalf("explicit empty target exclusion override rejected host target: %v", err)
	}
	if err := ValidateJobWithTargetExclusions(allowed, []string{"not-a-network"}); err == nil {
		t.Fatal("invalid exclusion was accepted")
	}
}

// A target that embeds an IPv4 address for translation follows the exclusions
// of that IPv4 address, and the error names it.
func TestTargetExclusionsCoverEmbeddedIPv4Targets(t *testing.T) {
	exclusions := []string{"192.0.2.7", "10.0.0.0/8", "2001:db8:bad::/48"}
	for _, test := range []struct {
		target string
		want   string
	}{
		{"64:ff9b::a00:1", `target "64:ff9b::a00:1" is excluded by scanner.target_exclusions (10.0.0.0/8 through the embedded IPv4 address 10.0.0.1)`},
		{"64:ff9b::192.0.2.7", `target "64:ff9b::192.0.2.7" is excluded by scanner.target_exclusions (192.0.2.7/32 through the embedded IPv4 address 192.0.2.7)`},
		{"64:ff9b:1::a00:1", `target "64:ff9b:1::a00:1" is excluded by scanner.target_exclusions (10.0.0.0/8 through the embedded IPv4 address 10.0.0.1)`},
		{"64:ff9b:1:a00:0:100::", `target "64:ff9b:1:a00:0:100::" is excluded by scanner.target_exclusions (10.0.0.0/8 through the embedded IPv4 address 10.0.0.1)`},
		{"64:ff9b::a00:0/120", `target "64:ff9b::a00:0/120" overlaps excluded network 10.0.0.0/8 through the embedded IPv4 network 10.0.0.0/24`},
		{"64:ff9b::192.0.2.0/124", `target "64:ff9b::192.0.2.0/124" overlaps excluded network 192.0.2.7/32 through the embedded IPv4 network 192.0.2.0/28`},
		{"64:ff9b:1::a00:0/120", `target "64:ff9b:1::a00:0/120" overlaps excluded network 10.0.0.0/8 through the embedded IPv4 network 10.0.0.0/24`},
		{"64:ff9b::/96", `target "64:ff9b::/96" overlaps excluded network 192.0.2.7/32 through the embedded IPv4 network 0.0.0.0/0`},
		{"2001:db8:bad::1", `target "2001:db8:bad::1" is excluded by scanner.target_exclusions (2001:db8:bad::/48)`},

		{target: "64:ff9b::808:808"},
		{target: "64:ff9b:1::808:808"},
		{target: "64:ff9b:1:808:8:800::"},
		{target: "64:ff9b::192.0.2.8"},
		{target: "64:ff9b::192.0.2.8/125"},
		{target: "64:ff9b::808:0/120"},
		{target: "2001:db8::a00:1"},
		{target: "2001:db8::a00:0/120"},
		{target: "2002:a00:1::1"},
	} {
		err := validateTargetWithExclusions(test.target, exclusions)
		if test.want == "" && err != nil || test.want != "" && (err == nil || err.Error() != test.want) {
			t.Errorf("target %s = %v, want %q", test.target, err, test.want)
		}
		if err := validateTargetWithExclusions(test.target, []string{}); err != nil {
			t.Errorf("target %s with scanner.target_exclusions: [] = %v", test.target, err)
		}
	}
}

func TestLogLevelValidation(t *testing.T) {
	base := Config{Version: 1, Database: "db", Retention: Duration(24 * time.Hour), Scheduler: Scheduler{MaxConcurrent: 1}, Web: Web{Listen: "127.0.0.1:8080"}}
	for _, level := range []string{"", "debug", "info", "warn", "error", "DEBUG"} {
		base.Log.Level = level
		if err := base.ValidateDeployment(); err != nil {
			t.Fatalf("log level %q rejected: %v", level, err)
		}
	}
	base.Log.Level = "trace"
	if err := base.ValidateDeployment(); err == nil || !strings.Contains(err.Error(), "log.level") {
		t.Fatalf("invalid log level was accepted: %v", err)
	}
}

func TestDeploymentTimezoneValidation(t *testing.T) {
	base := Config{Version: 1, Database: "db", Retention: Duration(24 * time.Hour), Scheduler: Scheduler{MaxConcurrent: 1}, Web: Web{Listen: "127.0.0.1:8080"}}
	location, err := base.Location()
	if err != nil || location != nil {
		t.Fatalf("omitted timezone resolved to %v, %v; want nil location and no error", location, err)
	}
	for _, name := range []string{"UTC", "Europe/Amsterdam", " America/New_York "} {
		base.Timezone = name
		if err := base.ValidateDeployment(); err != nil {
			t.Fatalf("timezone %q rejected: %v", name, err)
		}
		location, err := base.Location()
		if err != nil || location == nil || location.String() != strings.TrimSpace(name) {
			t.Fatalf("timezone %q resolved to %v, %v", name, location, err)
		}
	}
	for _, name := range []string{"Local", "local", "Mars/Olympus", "../etc/passwd", "/etc/localtime"} {
		base.Timezone = name
		if err := base.ValidateDeployment(); err == nil || !strings.Contains(err.Error(), "IANA time zone") {
			t.Fatalf("invalid timezone %q was accepted: %v", name, err)
		}
	}
}

func TestLoadTrimsDeploymentTimezoneAndRejectsInvalidZones(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	write := func(timezone string) {
		t.Helper()
		contents := "database: " + filepath.Join(dir, "db.sqlite") + "\ntimezone: \"" + timezone + "\"\n"
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(" Europe/Amsterdam ")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("valid timezone prevented deployment load: %v", err)
	}
	if cfg.Timezone != "Europe/Amsterdam" {
		t.Fatalf("timezone = %q, want trimmed Europe/Amsterdam", cfg.Timezone)
	}
	write("Not/AZone")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "timezone") {
		t.Fatalf("invalid timezone was accepted by Load: %v", err)
	}
	// Host recovery commands must keep working when monitor settings are broken.
	if _, err := LoadForAdmin(path); err != nil {
		t.Fatalf("admin loader rejected an invalid display timezone: %v", err)
	}
}

func TestSchedulerOmissionDefaultsRemainCompatible(t *testing.T) {
	var scheduler Scheduler
	if err := yaml.Unmarshal([]byte("max_probe_count: 0\n"), &scheduler); err != nil {
		t.Fatal(err)
	}
	if scheduler.maxProbeCountSet != true || scheduler.MaxProbeCount != 0 {
		t.Fatalf("scheduler presence marker = %#v, want explicit zero", scheduler)
	}
	cfg := Config{Version: 1, Database: "db", Retention: Duration(24 * time.Hour), Scheduler: Scheduler{MaxConcurrent: 1}}
	applyDefaults(&cfg)
	if cfg.Scheduler.MaxProbeCount != DefaultMaxProbeCount || cfg.Scheduler.MaxNaabuProbeCount != DefaultNaabuMaxProbeCount {
		t.Fatalf("omitted scheduler limits did not default: %#v", cfg.Scheduler)
	}
}

func TestRunOnStartDefaultAndExplicitTrue(t *testing.T) {
	defaultJob := NormalizeJob(Job{})
	if defaultJob.RunOnStart == nil || defaultJob.RunsOnStart() {
		t.Fatalf("omitted run_on_start resolved to %#v, want false", defaultJob.RunOnStart)
	}
	explicit := true
	explicitJob := NormalizeJob(Job{RunOnStart: &explicit})
	if !explicitJob.RunsOnStart() {
		t.Fatal("explicit run_on_start=true was not preserved")
	}
}

func TestLoadKeepsInvalidLegacyJobsInactive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `database: ` + filepath.Join(dir, "db.sqlite") + `
retention: 90d
jobs:
  - name: old-job
    schedule: "not a cron schedule"
    targets: []
    tcp:
      ports: "65536"
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("invalid inactive job prevented deployment load: %v", err)
	}
	if len(cfg.Jobs) != 1 || cfg.Jobs[0].Name != "old-job" {
		t.Fatalf("legacy jobs were not retained as metadata: %#v", cfg.Jobs)
	}
}

func TestLoadRejectsTrailingYAMLDocument(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `database: ` + filepath.Join(dir, "db.sqlite") + `
---
retention: 90d
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "exactly one YAML document") {
		t.Fatalf("expected duplicate-document error, got %v", err)
	}
}

func TestLoadForAdminSkipsMonitorValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `database: ` + filepath.Join(dir, "db.sqlite") + `
web:
  listen: 0.0.0.0:8080
notifications:
  urls: ["not-a-shoutrrr-url"]
jobs:
  - name: old-job
    schedule: "not a cron schedule"
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadForAdmin(path); err != nil {
		t.Fatalf("admin loader was coupled to monitor validation: %v", err)
	}
}

func TestWebListenerMustBeLoopback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `database: ` + filepath.Join(dir, "db.sqlite") + `
retention: 90d
web:
  listen: 0.0.0.0:8080
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected loopback validation error, got %v", err)
	}
}

func TestScheduleRejectsEmbeddedTimezonePrefix(t *testing.T) {
	job := NormalizeJob(Job{
		Name:     "prefixed",
		Schedule: "CRON_TZ=UTC 0 * * * *",
		Timezone: "UTC",
		Targets:  []string{"192.0.2.1"},
		TCP:      &Protocol{Ports: "443", Mode: "connect"},
	})
	if err := ValidateJob(job); err == nil || !strings.Contains(err.Error(), "timezone field") {
		t.Fatalf("expected embedded timezone prefix to be rejected, got %v", err)
	}
}

func TestValidateJobRejectsScheduleThatNeverFires(t *testing.T) {
	job := NormalizeJob(Job{
		Name:     "impossible",
		Schedule: "0 0 30 2 *",
		Timezone: "UTC",
		Targets:  []string{"192.0.2.1"},
		TCP:      &Protocol{Ports: "443", Mode: "connect"},
	})
	if err := ValidateJob(job); err == nil || !strings.Contains(err.Error(), "schedule never fires") {
		t.Fatalf("expected never-firing schedule to be rejected, got %v", err)
	}
}

func TestValidateJobBoundsNameLengthAndCharacters(t *testing.T) {
	named := func(name string) Job {
		return NormalizeJob(Job{Name: name, Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.1"}, TCP: &Protocol{Ports: "443", Mode: "connect"}})
	}
	// The limit counts characters, not bytes.
	for _, name := range []string{strings.Repeat("a", MaxJobNameRunes), strings.Repeat("é", MaxJobNameRunes), "Production edge (EU)"} {
		if err := ValidateJob(named(name)); err != nil {
			t.Fatalf("valid name of %d characters rejected: %v", len([]rune(name)), err)
		}
	}
	tooLong := strings.Repeat("a", MaxJobNameRunes+1)
	for name, value := range map[string]string{"too long": tooLong, "NUL": "edge\x00job", "line break": "edge\njob", "C1 control": "edge\u0085job"} {
		err := ValidateJob(named(value))
		if err == nil || !strings.Contains(err.Error(), "job name") {
			t.Fatalf("%s name error = %v, want a job name error", name, err)
		}
		if strings.Contains(err.Error(), tooLong) {
			t.Fatalf("%s name error echoes the rejected name", name)
		}
	}
}

func TestSecurityHashIncludesAssumeAlive(t *testing.T) {
	trueValue, falseValue := true, false
	base := Job{Targets: []string{"192.0.2.1"}, MaxExpandedHosts: 1, AssumeAlive: &trueValue, TCP: &Protocol{Ports: "443", Mode: "syn"}}
	changed := base
	changed.AssumeAlive = &falseValue
	if base.SecurityHash() == changed.SecurityHash() {
		t.Fatal("assume_alive change did not alter security hash")
	}
	withoutField := base
	withoutField.AssumeAlive = nil
	if base.SecurityHash() != withoutField.SecurityHash() {
		t.Fatal("omitted assume_alive does not resolve to the default")
	}
}

func TestDNSComparisonModeDefaultsSafelyAndChangesSecurityScope(t *testing.T) {
	base := Job{
		Name: "dns-monitor", Schedule: "0 * * * *", Timezone: "UTC",
		Targets: []string{"edge.example"}, TCP: &Protocol{Ports: "443", Mode: "connect"},
	}
	defaultMode := NormalizeJob(base)
	if defaultMode.DNSComparisonMode != DNSComparisonAddressSensitive {
		t.Fatalf("default DNS comparison mode = %q, want %q", defaultMode.DNSComparisonMode, DNSComparisonAddressSensitive)
	}
	explicitDefault := base
	explicitDefault.DNSComparisonMode = DNSComparisonAddressSensitive
	if defaultMode.SecurityHash() != explicitDefault.SecurityHash() {
		t.Fatal("explicit historical DNS mode changed the default security hash")
	}
	aggregate := base
	aggregate.DNSComparisonMode = DNSComparisonAggregate
	if defaultMode.SecurityHash() == aggregate.SecurityHash() {
		t.Fatal("aggregate DNS comparison did not change the security hash")
	}
	if err := ValidateJob(aggregate); err != nil {
		t.Fatalf("aggregate DNS mode was rejected: %v", err)
	}
	invalid := base
	invalid.DNSComparisonMode = "ignore-everything"
	if err := ValidateJob(invalid); err == nil || !strings.Contains(err.Error(), "dns_comparison_mode") {
		t.Fatalf("invalid DNS comparison mode error = %v, want field validation", err)
	}
}

func TestAddressSensitiveModePreservesLegacySecurityHash(t *testing.T) {
	job := NormalizeJob(Job{
		Targets: []string{"edge.example"},
		TCP:     &Protocol{Ports: "443", Mode: "connect"},
	})
	type legacySecurityJob struct {
		Targets     []string
		Max         int
		AssumeAlive bool
		TCP, UDP    *securityProtocol
	}
	var legacyTCP *securityProtocol
	if job.TCP != nil {
		legacyTCP = &securityProtocol{
			Ports: job.TCP.Ports, Mode: job.TCP.Mode,
			ServiceDetection: job.TCP.ServiceDetection, Engine: job.TCP.Engine,
			NSEProfile: job.TCP.NSEProfile, NSEArgs: job.TCP.NSEArgs,
		}
	}
	legacy := legacySecurityJob{
		Targets: append([]string(nil), job.Targets...), Max: job.MaxExpandedHosts,
		AssumeAlive: job.AssumesAlive(), TCP: legacyTCP,
	}
	sort.Strings(legacy.Targets)
	encoded, err := yaml.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256(encoded)
	if got, want := job.SecurityHash(), hex.EncodeToString(expected[:]); got != want {
		t.Fatalf("address-sensitive hash = %s, want pre-feature hash %s", got, want)
	}
}

func TestPortExpressionsNormalizeToTheSameSecurityScope(t *testing.T) {
	base := NormalizeJob(Job{Targets: []string{"192.0.2.1"}, TCP: &Protocol{Ports: "22,443", Mode: "connect"}})
	equivalent := NormalizeJob(Job{Targets: []string{"192.0.2.1"}, TCP: &Protocol{Ports: "443, 22,22", Mode: "connect"}})
	if base.TCP.Ports != "22,443" || equivalent.TCP.Ports != "22,443" {
		t.Fatalf("normalized port expressions = %q and %q, want both 22,443", base.TCP.Ports, equivalent.TCP.Ports)
	}
	if base.SecurityHash() != equivalent.SecurityHash() {
		t.Fatal("equivalent port expressions produced different security hashes")
	}
	changed := NormalizeJob(Job{Targets: []string{"192.0.2.1"}, TCP: &Protocol{Ports: "22,444", Mode: "connect"}})
	if base.SecurityHash() == changed.SecurityHash() {
		t.Fatal("a real port-set change did not alter the security hash")
	}
	ranged := NormalizeJob(Job{Targets: []string{"192.0.2.1"}, TCP: &Protocol{Ports: "1-3,2,4", Mode: "connect"}})
	if ranged.TCP.Ports != "1-4" {
		t.Fatalf("adjacent and duplicate ranges normalized to %q, want 1-4", ranged.TCP.Ports)
	}
}

func TestNormalizeStoredJobRetainsLegacyPortScopeHash(t *testing.T) {
	legacy := Job{Targets: []string{"192.0.2.1"}, TCP: &Protocol{Ports: "443, 22", Mode: "connect"}}
	stored := NormalizeStoredJob(legacy)
	oldHash := stored.LegacySecurityHash()
	if oldHash == "" {
		t.Fatal("stored job did not retain its old raw-expression hash")
	}
	if stored.TCP.Ports != "22,443" {
		t.Fatalf("stored ports = %q, want canonical 22,443", stored.TCP.Ports)
	}
	legacyScope := NormalizeJob(legacy)
	legacyScope.TCP.Ports = legacy.TCP.Ports
	if want := legacyScope.securityHashNormalized(); oldHash != want {
		t.Fatalf("legacy hash = %q, want previous raw-port hash %q", oldHash, want)
	}
	if stored.LegacySecurityHash() != oldHash {
		t.Fatalf("legacy hash = %q, want %q", stored.LegacySecurityHash(), oldHash)
	}
	if stored.SecurityHash() == oldHash {
		t.Fatal("canonical scope hash unexpectedly equals legacy raw-expression hash")
	}
	if got := NormalizeStoredJob(NormalizeJob(legacy)).LegacySecurityHash(); got != "" {
		t.Fatalf("canonical stored job retained a legacy hash %q", got)
	}
	if got := NormalizeStoredJob(stored).LegacySecurityHash(); got != "" {
		t.Fatalf("already-normalized stored job retained a stale legacy hash %q", got)
	}
	legacyUDP := Job{Targets: []string{"192.0.2.1"}, UDP: &Protocol{Ports: "443, 22"}}
	storedUDP := NormalizeStoredJob(legacyUDP)
	legacyUDPScope := NormalizeJob(legacyUDP)
	legacyUDPScope.UDP.Ports = legacyUDP.UDP.Ports
	if storedUDP.UDP.Ports != "22,443" || storedUDP.LegacySecurityHash() != legacyUDPScope.securityHashNormalized() {
		t.Fatalf("legacy UDP job = ports %q, hash %q; want canonical 22,443 and previous raw-port hash %q", storedUDP.UDP.Ports, storedUDP.LegacySecurityHash(), legacyUDPScope.securityHashNormalized())
	}
	legacyNaabu := NormalizeStoredJob(Job{TCP: &Protocol{Engine: EngineNaabuNmap, Ports: "443"}})
	if legacyNaabu.TCP.Ports != NaabuFullPortExpression || legacyNaabu.LegacySecurityHash() != "" {
		t.Fatalf("legacy Naabu normalization = ports %q, legacy hash %q", legacyNaabu.TCP.Ports, legacyNaabu.LegacySecurityHash())
	}
}

func TestNaabuPipelineDefaultsConfirmationToConnect(t *testing.T) {
	job := NormalizeJob(Job{TCP: &Protocol{Engine: EngineNaabuNmap, Naabu: &NaabuOptions{ScanType: "connect"}}})
	if job.TCP == nil || job.TCP.Mode != "connect" {
		t.Fatalf("Naabu confirmation mode = %#v, want connect", job.TCP)
	}
	explicit := NormalizeJob(Job{TCP: &Protocol{Engine: EngineNaabuNmap, Mode: "syn", Naabu: &NaabuOptions{ScanType: "connect"}}})
	if explicit.TCP == nil || explicit.TCP.Mode != "syn" {
		t.Fatalf("explicit Naabu confirmation mode changed = %#v", explicit.TCP)
	}
	nmap := NormalizeJob(Job{TCP: &Protocol{Engine: EngineNmap, Naabu: nil}})
	if nmap.TCP == nil || nmap.TCP.Mode != "syn" {
		t.Fatalf("Nmap-only default mode = %#v, want syn", nmap.TCP)
	}
}

func TestResumeWindowDefaultsAndExecutionHash(t *testing.T) {
	job := NormalizeJob(Job{Name: "resume", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.1"}, TCP: &Protocol{Ports: "1", Mode: "syn"}})
	if job.ResumeWindowValue() != 8*24*time.Hour {
		t.Fatalf("resume window default = %s", job.ResumeWindowValue())
	}
	changed := job
	changed.Timing = "fast"
	if job.ExecutionHash() == changed.ExecutionHash() {
		t.Fatal("timing change did not alter execution hash")
	}
	if job.SecurityHash() != changed.SecurityHash() {
		t.Fatal("timing change unexpectedly altered security hash")
	}
	changed.Timeout = Duration(2 * time.Hour)
	if job.ExecutionHash() == changed.ExecutionHash() {
		t.Fatal("timeout change did not alter execution hash")
	}
	changed.ResumeWindow = Duration(31 * 24 * time.Hour)
	if err := ValidateJob(changed); err == nil || !strings.Contains(err.Error(), "resume_window") {
		t.Fatalf("invalid resume window accepted: %v", err)
	}
}

func TestCanonicalTargetsRejectEquivalentForms(t *testing.T) {
	for _, targets := range [][]string{
		{"192.168.1.1/24", "192.168.1.0/24"},
		{"192.168.1.1", "192.168.1.1/32"},
		{"2001:0db8:0:0:0:0:0:1", "2001:db8::1"},
		{"Router.Example", "router.example"},
	} {
		job := NormalizeJob(Job{Name: "duplicate", Schedule: "0 * * * *", Timezone: "UTC", Targets: targets, TCP: &Protocol{Ports: "443", Mode: "connect"}})
		if err := ValidateJob(job); err == nil {
			t.Fatalf("equivalent targets were accepted: %#v (normalized=%#v)", targets, job.Targets)
		}
	}
}

func TestNormalizeJobCanonicalizesTargets(t *testing.T) {
	job := NormalizeJob(Job{Targets: []string{"  192.168.1.1/24 ", "2001:0db8:0:0:0:0:0:1", "Router.Example"}})
	want := []string{"192.168.1.0/24", "2001:db8::1", "router.example"}
	if !reflect.DeepEqual(job.Targets, want) {
		t.Fatalf("canonical targets = %#v, want %#v", job.Targets, want)
	}
}

func TestNormalizeJobDoesNotMutateCallerOwnedValues(t *testing.T) {
	targets := []string{"  192.0.2.1/32 "}
	naabu := &NaabuOptions{}
	tcp := &Protocol{Engine: EngineNaabuNmap, Ports: "443", Naabu: naabu}
	job := Job{Targets: targets, TCP: tcp}

	_ = job.SecurityHash()
	if targets[0] != "  192.0.2.1/32 " || tcp.Ports != "443" || tcp.Mode != "" || naabu.Rate != 0 {
		t.Fatalf("SecurityHash mutated caller-owned job: targets=%q tcp=%+v naabu=%+v", targets, tcp, naabu)
	}

	normalized := NormalizeJob(job)
	if normalized.Targets[0] != "192.0.2.1" || normalized.TCP.Ports != NaabuFullPortExpression || normalized.TCP.Naabu.Rate == 0 {
		t.Fatalf("normalized values = targets %q protocol %+v, want canonical copies with defaults", normalized.Targets, normalized.TCP)
	}
	if &normalized.Targets[0] == &targets[0] || normalized.TCP == tcp || normalized.TCP.Naabu == naabu {
		t.Fatal("normalization reused caller-owned slices or protocol pointers")
	}
}

func TestNormalizeJobCanonicalizesNotificationDestinations(t *testing.T) {
	job := NormalizeJob(Job{NotificationDestinations: []string{" managed:b ", "file:a", "managed:b", ""}})
	want := []string{"file:a", "managed:b"}
	if !reflect.DeepEqual(job.NotificationDestinations, want) {
		t.Fatalf("notification destinations = %#v, want %#v", job.NotificationDestinations, want)
	}
	empty := NormalizeJob(Job{NotificationDestinations: []string{}})
	if empty.NotificationDestinations == nil {
		t.Fatal("explicit empty notification selection became nil")
	}
	legacy := NormalizeJob(Job{})
	if legacy.NotificationDestinations != nil {
		t.Fatalf("omitted notification selection = %#v, want nil", legacy.NotificationDestinations)
	}
}

func TestNotificationDestinationsJSONPreservesSilentSelection(t *testing.T) {
	legacy, err := json.Marshal(Job{})
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := json.Marshal(Job{NotificationDestinations: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(legacy), `"notification_destinations":null`) {
		t.Fatalf("legacy notification selection was not represented as null: %s", legacy)
	}
	if !strings.Contains(string(explicit), `"notification_destinations":[]`) {
		t.Fatalf("explicit empty notification selection was omitted: %s", explicit)
	}
	var roundTrip Job
	if err := json.Unmarshal(explicit, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if roundTrip.NotificationDestinations == nil || len(roundTrip.NotificationDestinations) != 0 {
		t.Fatalf("explicit empty selection did not survive JSON round trip: %#v", roundTrip.NotificationDestinations)
	}
}

func TestNotificationDestinationsDoNotChangeSecurityHash(t *testing.T) {
	base := NormalizeJob(Job{Targets: []string{"192.0.2.1"}, TCP: &Protocol{Ports: "443", Mode: "syn"}})
	changed := base
	changed.NotificationDestinations = []string{"managed:alerts"}
	if base.SecurityHash() != changed.SecurityHash() {
		t.Fatal("notification routing unexpectedly changed the security hash")
	}
}

func TestEstimateJobWorkIncludesProtocolsAndServiceCost(t *testing.T) {
	job := NormalizeJob(Job{
		Targets: []string{"192.0.2.0/30", "router.example"},
		TCP:     &Protocol{Ports: "22,443", Mode: "connect", ServiceDetection: true},
		UDP:     &Protocol{Ports: "53"},
	})
	estimate, err := EstimateJobWork(job)
	if err != nil {
		t.Fatal(err)
	}
	if estimate.Hosts != 5 || estimate.TCPPorts != 2 || estimate.UDPPorts != 1 || estimate.UnknownDNS != 1 {
		t.Fatalf("unexpected work estimate: %#v", estimate)
	}
	// TCP service detection doubles its probes: 5*(2*2 + 1) = 25.
	if estimate.Probes != 25 || estimate.NmapInvocations == 0 || estimate.EstimatedSeconds != 0 {
		t.Fatalf("unexpected probe estimate: %#v", estimate)
	}
}

func TestEstimateNaabuWorkDoesNotPredictDuration(t *testing.T) {
	job := NormalizeJob(Job{
		Targets: []string{"192.0.2.10"},
		TCP: &Protocol{
			Engine: EngineNaabuNmap,
			Naabu:  &NaabuOptions{Rate: 100, Retries: 5, TimeoutMS: 5000},
		},
	})
	estimate, err := EstimateJobWork(job)
	if err != nil {
		t.Fatal(err)
	}
	if estimate.Probes != 65_535 || estimate.NaabuProbes != 65_535 {
		t.Fatalf("full-range probe count = %d/%d, want 65535", estimate.Probes, estimate.NaabuProbes)
	}
	if estimate.EstimatedSeconds != 0 {
		t.Fatalf("estimated duration = %d seconds, want unknown (zero)", estimate.EstimatedSeconds)
	}
	encoded, err := json.Marshal(estimate)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "estimated_seconds") {
		t.Fatalf("unknown duration should be omitted from the work estimate: %s", encoded)
	}
}

func TestNotificationEnvironment(t *testing.T) {
	t.Setenv("EDGEWATCH_TEST_URL", "generic://localhost/example")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `version: 1
database: ` + filepath.Join(dir, "db.sqlite") + `
web:
  auth_key_file: /run/secrets/edgewatch-auth-key
notifications:
  encryption_key_file: /run/secrets/edgewatch-notification-key
  urls: ["${EDGEWATCH_TEST_URL}"]
jobs:
  - name: test
    schedule: "0 0 * * *"
    targets: ["192.0.2.1"]
    tcp: {ports: "443"}
`
	os.WriteFile(path, []byte(yaml), 0o600)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notifications.URLs[0] != "generic://localhost/example" {
		t.Fatal("environment not expanded")
	}
	if cfg.Notifications.EncryptionKeyFile != "/run/secrets/edgewatch-notification-key" {
		t.Fatalf("encryption key file not retained: %q", cfg.Notifications.EncryptionKeyFile)
	}
	if cfg.Web.AuthKeyFile != "/run/secrets/edgewatch-auth-key" {
		t.Fatalf("auth key file not retained: %q", cfg.Web.AuthKeyFile)
	}
}

func TestNaabuOptionsJSONRoundTripPreservesExplicitZeroValues(t *testing.T) {
	original := NaabuOptions{
		ScanType: "connect", Rate: 1000, Workers: 25, Retries: 0,
		TimeoutMS: 1000, WarmUpSeconds: 0, Verify: false, AddressBatchSize: 16,
		RetriesSet: true, WarmUpSecondsSet: true, VerifySet: true,
	}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "RetriesSet") || strings.Contains(string(raw), "VerifySet") {
		t.Fatalf("presence markers leaked into JSON: %s", raw)
	}
	var roundTrip NaabuOptions
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatal(err)
	}
	ApplyNaabuDefaultsForScanner(&roundTrip)
	if roundTrip.Retries != 0 || roundTrip.WarmUpSeconds != 0 || roundTrip.Verify {
		t.Fatalf("explicit zero/false values were defaulted: %#v", roundTrip)
	}
	if !roundTrip.RetriesSet || !roundTrip.WarmUpSecondsSet || !roundTrip.VerifySet {
		t.Fatalf("presence markers were not restored: %#v", roundTrip)
	}
}

func TestScannerProfileExecutionAndSecurityHashes(t *testing.T) {
	base := NormalizeJob(Job{Targets: []string{"192.0.2.1"}, TCP: &Protocol{Ports: "443", Mode: "syn", Engine: EngineNmap}})
	pinned := base
	protocol := *base.TCP
	pinned.TCP = &protocol
	pinned.TCP.ProfileID = "profile-a"
	pinned.TCP.ProfileRevision = 2
	if base.SecurityHash() != pinned.SecurityHash() {
		t.Fatal("profile provenance unexpectedly changed the monitored security hash")
	}
	if base.ExecutionHash() == pinned.ExecutionHash() {
		t.Fatal("profile provenance did not change the execution hash")
	}
	changed := base
	changedProtocol := *base.TCP
	changed.TCP = &changedProtocol
	changed.TCP.Engine = EngineNaabuNmap
	changed.TCP.Naabu = &NaabuOptions{ScanType: "syn", Rate: 1000, Workers: 25, Retries: 3, TimeoutMS: 1000, WarmUpSeconds: 2, Verify: true, AddressBatchSize: 16}
	if base.SecurityHash() == changed.SecurityHash() {
		t.Fatal("scanner engine change did not change the security hash")
	}
}

func TestNormalizeNaabuForcesFullTCPRange(t *testing.T) {
	job := NormalizeJob(Job{
		Targets: []string{"192.0.2.1"},
		TCP:     &Protocol{Engine: EngineNaabuNmap, Ports: "22", Naabu: &NaabuOptions{}},
	})
	if job.TCP == nil || job.TCP.Ports != NaabuFullPortExpression {
		t.Fatalf("Naabu port scope = %#v, want %q", job.TCP, NaabuFullPortExpression)
	}
	if _, err := ParsePorts(job.TCP.Ports); err != nil {
		t.Fatalf("normalized Naabu scope is not parseable: %v", err)
	}
}

func TestScannerProfileValidationRejectsUnsafeFlagsAndEngineMismatch(t *testing.T) {
	validNaabu := ScannerProfile{Engine: EngineNaabuNmap, Naabu: BuiltinNaabuProfile().Naabu, NaabuArgs: []string{PlaceholderTargetsFile, PlaceholderPorts, PlaceholderStructuredOutput}}
	for _, value := range []string{"-A", "-O", "-R", "-V", "-sC", "--traceroute", "-Pn", "--script=default", "$(touch /tmp/x)", "/bin/sh", "evil.example", "evil", "192.0.2.10", "-", "--"} {
		profile := validNaabu
		profile.NaabuArgs = append([]string(nil), validNaabu.NaabuArgs...)
		profile.NaabuArgs = append(profile.NaabuArgs, value)
		if err := ValidateScannerProfile(profile); err == nil {
			t.Errorf("unsafe scanner argument %q was accepted", value)
		}
	}
	profile := ScannerProfile{Engine: EngineNmap, NaabuArgs: []string{"-rate", "100"}}
	if err := ValidateScannerProfile(profile); err == nil || !strings.Contains(err.Error(), "naabu arguments") {
		t.Fatalf("Nmap profile accepted Naabu arguments: %v", err)
	}
}

func TestScannerProfileValidationAllowsSafeScalarOperands(t *testing.T) {
	profile := ScannerProfile{Engine: EngineNmap, NmapArgs: []string{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput, "--host-timeout", "5m", "--min-rate", "1000"}}
	if err := ValidateScannerProfile(profile); err != nil {
		t.Fatalf("safe scalar operands were rejected: %v", err)
	}
	for _, value := range []string{"--host-timeout=/etc/passwd", "--min-rate=$(touch /tmp/x)", "--max-rate=evil.example", "--max-rate=foo=bar"} {
		profile.NmapArgs = []string{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput, value}
		if err := ValidateScannerProfile(profile); err == nil {
			t.Errorf("unsafe inline operand %q was accepted", value)
		}
	}
	for _, args := range [][]string{
		{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput, "--host-timeout"},
		{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput, "--host-timeout", PlaceholderAddress},
		{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput, "--host-timeout", "--min-rate"},
	} {
		profile.NmapArgs = args
		if err := ValidateScannerProfile(profile); err == nil {
			t.Errorf("malformed operand list was accepted: %#v", args)
		}
	}
}

func TestScannerProfileValidationBoundsResourceOperands(t *testing.T) {
	base := []string{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput}
	for _, value := range []string{"--min-rate", "100001", "--max-rate=0", "--max-retries", "11", "--min-hostgroup", "0", "--host-timeout", "0s", "--initial-rtt-timeout=61s"} {
		profile := ScannerProfile{Engine: EngineNmap, NmapArgs: append(append([]string(nil), base...), strings.Fields(value)...)}
		if err := ValidateScannerProfile(profile); err == nil {
			t.Errorf("out-of-range resource operand %q was accepted", value)
		}
	}
}

func TestScannerProfileValidationRejectsBareScalarTargets(t *testing.T) {
	profile := ScannerProfile{Engine: EngineNmap, NmapArgs: []string{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput, "123"}}
	if err := ValidateScannerProfile(profile); err == nil {
		t.Fatal("bare numeric positional argument was accepted as a safe profile value")
	}
	profile.NmapArgs = []string{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput, "connect"}
	if err := ValidateScannerProfile(profile); err == nil {
		t.Fatal("bare enum positional argument was accepted as a safe profile value")
	}
}

func TestScannerProfileValidationRejectsDuplicatePlaceholders(t *testing.T) {
	profile := ScannerProfile{Engine: EngineNmap, NmapArgs: []string{PlaceholderAddress, PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput}}
	if err := ValidateScannerProfile(profile); err == nil {
		t.Fatal("duplicate address placeholder was accepted")
	}
}

func TestScannerProfileValidationRejectsUnknownFlags(t *testing.T) {
	profile := ScannerProfile{Engine: EngineNmap, NmapArgs: []string{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput, "--not-an-edgewatch-option"}}
	if err := ValidateScannerProfile(profile); err == nil || !strings.Contains(err.Error(), "approved scanner option") {
		t.Fatalf("unknown scanner flag was accepted: %v", err)
	}
}

func TestScannerProfilePreviewDoesNotDuplicateManagedArguments(t *testing.T) {
	profile := ScannerProfile{
		Engine:    EngineNaabuNmap,
		Naabu:     BuiltinNaabuProfile().Naabu,
		NaabuArgs: []string{PlaceholderTargetsFile, PlaceholderPorts, PlaceholderStructuredOutput, "-verbose"},
		NmapArgs:  []string{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput, "-v"},
	}
	previews, err := RenderScannerProfilePreview(profile)
	if err != nil {
		t.Fatal(err)
	}
	if len(previews) != 2 {
		t.Fatalf("preview count = %d, want Naabu and Nmap", len(previews))
	}
	if got := strings.Count(strings.Join(previews[0].Args, " "), "/tmp/edgewatch-targets.txt"); got != 1 {
		t.Fatalf("Naabu preview rendered target file %d times: %#v", got, previews[0].Args)
	}
	// A stored profile's Naabu verbosity flag is dropped, as at run time.
	if slices.Contains(previews[0].Args, "-verbose") {
		t.Fatalf("Naabu preview kept a verbosity flag beside -silent: %#v", previews[0].Args)
	}
	if got := strings.Count(strings.Join(previews[1].Args, " "), "192.0.2.10"); got != 1 {
		t.Fatalf("Nmap preview rendered address %d times: %#v", got, previews[1].Args)
	}
	countArg := func(args []string, want string) int {
		count := 0
		for _, arg := range args {
			if arg == want {
				count++
			}
		}
		return count
	}
	if got := countArg(previews[0].Args, "-p"); got != 1 {
		t.Fatalf("Naabu preview rendered managed port scope %d times: %#v", got, previews[0].Args)
	}
	if got := countArg(previews[1].Args, "-oX"); got != 1 {
		t.Fatalf("Nmap preview rendered structured output %d times: %#v", got, previews[1].Args)
	}
}

func TestValidateJobRejectsNaabuConnectHostDiscovery(t *testing.T) {
	alive, discover := true, false
	job := func(scanType string, assumeAlive *bool) Job {
		return Job{Name: "edge", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.1"}, AssumeAlive: assumeAlive, TCP: &Protocol{Engine: EngineNaabuNmap, Ports: "443", Naabu: &NaabuOptions{ScanType: scanType}}}
	}
	err := ValidateJob(job("connect", &discover))
	var field *FieldValidationError
	if !errors.As(err, &field) || field.Field != "assume_alive" {
		t.Fatalf("Naabu connect with host discovery error = %v, want an assume_alive field error", err)
	}
	if !strings.Contains(err.Error(), "Naabu connect discovery requires assume_alive") {
		t.Fatalf("error = %q, want the scanner's explanation", err)
	}
	for name, valid := range map[string]Job{
		"connect assuming alive": job("connect", &alive),
		"connect default":        job("connect", nil),
		"syn with discovery":     job("syn", &discover),
		"nmap with discovery":    {Name: "edge", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.1"}, AssumeAlive: &discover, TCP: &Protocol{Engine: EngineNmap, Ports: "443", Mode: "connect"}},
	} {
		if err := ValidateJob(valid); err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
}

func TestScannerSandboxModes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	load := func(mode string) (*Config, error) {
		t.Helper()
		path := filepath.Join(dir, "config-"+strings.TrimSpace(mode)+".yaml")
		yaml := "database: " + filepath.Join(dir, "db.sqlite") + "\nscanner:\n  sandbox: \"" + mode + "\"\n"
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	for mode, want := range map[string]string{"auto": ScannerSandboxAuto, " Required ": ScannerSandboxRequired, "OFF": ScannerSandboxOff} {
		cfg, err := load(mode)
		if err != nil {
			t.Fatalf("scanner.sandbox %q: %v", mode, err)
		}
		if cfg.Scanner.Sandbox != want {
			t.Fatalf("scanner.sandbox %q = %q, want %q", mode, cfg.Scanner.Sandbox, want)
		}
	}
	if _, err := load("strict"); err == nil || !strings.Contains(err.Error(), "scanner.sandbox must be auto, required, or off") {
		t.Fatalf("unknown scanner.sandbox error = %v", err)
	}
}

func TestScannerLandlockModes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	load := func(name, scanner string) (*Config, error) {
		t.Helper()
		path := filepath.Join(dir, "config-"+name+".yaml")
		yaml := "database: " + filepath.Join(dir, "db.sqlite") + "\nscanner:\n" + scanner
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	for mode, want := range map[string]string{"auto": ScannerSandboxAuto, " Required ": ScannerSandboxRequired, "OFF": ScannerSandboxOff} {
		cfg, err := load(strings.TrimSpace(mode), "  landlock: \""+mode+"\"\n")
		if err != nil {
			t.Fatalf("scanner.landlock %q: %v", mode, err)
		}
		if cfg.Scanner.Landlock != want {
			t.Fatalf("scanner.landlock %q = %q, want %q", mode, cfg.Scanner.Landlock, want)
		}
	}
	if _, err := load("strict", "  landlock: strict\n"); err == nil || !strings.Contains(err.Error(), "scanner.landlock must be auto, required, or off") {
		t.Fatalf("unknown scanner.landlock error = %v", err)
	}
	// scanner.sandbox off turns off Landlock too, so requiring it would
	// refuse every start.
	if _, err := load("contradiction", "  sandbox: off\n  landlock: required\n"); err == nil || !strings.Contains(err.Error(), "scanner.landlock cannot be required while scanner.sandbox is off") {
		t.Fatalf("required Landlock with the sandbox off = %v", err)
	}
	if cfg, err := load("off", "  sandbox: off\n  landlock: auto\n"); err != nil || cfg.Scanner.Landlock != ScannerSandboxAuto {
		t.Fatalf("auto Landlock with the sandbox off = %v", err)
	}
}

func TestNotificationSandboxModes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	load := func(name, mode string) (*Config, error) {
		t.Helper()
		path := filepath.Join(dir, "config-"+name+".yaml")
		yaml := "database: " + filepath.Join(dir, "db.sqlite") + "\nnotifications:\n  sandbox: \"" + mode + "\"\n"
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	for mode, want := range map[string]string{"auto": ScannerSandboxAuto, " Required ": ScannerSandboxRequired, "OFF": ScannerSandboxOff} {
		cfg, err := load(strings.TrimSpace(mode), mode)
		if err != nil {
			t.Fatalf("notifications.sandbox %q: %v", mode, err)
		}
		if cfg.Notifications.Sandbox != want {
			t.Fatalf("notifications.sandbox %q = %q, want %q", mode, cfg.Notifications.Sandbox, want)
		}
	}
	if _, err := load("strict", "strict"); err == nil || !strings.Contains(err.Error(), "notifications.sandbox must be auto, required, or off") {
		t.Fatalf("unknown notifications.sandbox error = %v", err)
	}
}
