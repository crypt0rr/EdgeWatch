package scanner

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/sandbox"
)

type trackedNaabuReservation struct {
	finishCalls int
	released    bool
	quarantined bool
}

func (*trackedNaabuReservation) scannerReservation() *sandbox.ScannerIdentityReservation { return nil }

func (reservation *trackedNaabuReservation) Finish(cleanupSucceeded bool) error {
	reservation.finishCalls++
	reservation.released = cleanupSucceeded
	reservation.quarantined = !cleanupSucceeded
	return nil
}

func testNaabuOptions() config.NaabuOptions {
	options := config.NaabuOptions{ScanType: "connect", Rate: 1000, Workers: 25, Retries: 3, TimeoutMS: 1000, WarmUpSeconds: 2, AddressBatchSize: 16}
	config.ApplyNaabuDefaultsForScanner(&options)
	return options
}

func writeNaabuFixture(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "naabu")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunNaabuSuccessParsesJSONAndReportsLiveness(t *testing.T) {
	path := writeNaabuFixture(t, "printf '%s\\n' '{\"ip\":\"192.0.2.1\",\"port\":443,\"protocol\":\"tcp\",\"mac_address\":\"aa:bb\"}' >&1\nprintf '%s\\n' 'discovery complete' >&2\n")
	n := NewWithNaabu("missing-nmap", path)
	var reports []invocationProgress
	results, stderr, err := n.runNaabu(context.Background(), testNaabuOptions(), nil, []string{"192.0.2.1"}, func(progress invocationProgress) {
		reports = append(reports, progress)
	})
	if err != nil {
		t.Fatalf("runNaabu success = %v (stderr %q)", err, stderr)
	}
	if len(results.ports) != 1 || !slices.Equal(results.ports["192.0.2.1"], []int{443}) || !slices.Equal(results.macs["192.0.2.1"], []string{"aa:bb"}) || len(results.truncated) != 0 {
		t.Fatalf("parsed results = %#v", results)
	}
	if !strings.Contains(stderr, "discovery complete") {
		t.Fatalf("stderr = %q", stderr)
	}
	if len(reports) == 0 || reports[len(reports)-1].Alive {
		t.Fatalf("liveness reports = %#v", reports)
	}
	foundOutput := false
	for _, report := range reports {
		if strings.Contains(report.Output, "discovery complete") {
			foundOutput = true
		}
	}
	if !foundOutput {
		t.Fatalf("diagnostic output was not reported: %#v", reports)
	}
}

func TestRunNaabuCleanupRemovesScannerCreatedFIFOAndKeepsResults(t *testing.T) {
	path := writeNaabuFixture(t, `printf 'tmp=%s\n' "$TMPDIR" >&2
printf '%s\n' '{"ip":"192.0.2.1","port":443,"protocol":"tcp"}'
mkfifo "$TMPDIR/scanner-fifo"
`)
	n := NewWithNaabu("missing-nmap", path)
	results, stderr, err := n.runNaabu(context.Background(), testNaabuOptions(), nil, []string{"192.0.2.1"})
	if err != nil {
		t.Fatalf("runNaabu cleanup = %v (stderr %q)", err, stderr)
	}
	if len(results.ports) != 1 || len(results.macs) != 0 || len(results.truncated) != 0 {
		t.Fatalf("cleaned Naabu results = %#v, want the confirmed port", results)
	}
	var temporaryPath string
	for _, line := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(line, "tmp=") {
			temporaryPath = strings.TrimPrefix(line, "tmp=")
			break
		}
	}
	if temporaryPath == "" || filepath.Base(filepath.Dir(temporaryPath)) == "" || !strings.HasPrefix(filepath.Base(filepath.Dir(temporaryPath)), "edgewatch-naabu-root-") || !strings.HasPrefix(filepath.Base(temporaryPath), "edgewatch-naabu-") {
		t.Fatalf("cleanup test did not report its private temp path: %q", stderr)
	}
	defer os.RemoveAll(filepath.Dir(temporaryPath))
	if _, err := os.Lstat(temporaryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scanner temporary leaf remains after cleanup: %v", err)
	}
}

func TestNaabuCancellationRetainsSanitizedLifecycleFailure(t *testing.T) {
	for _, test := range []struct {
		name string
		kind naabuLifecycleFailureKind
		want string
	}{
		{name: "process-tree proof", kind: naabuLifecycleProcessTreeProof, want: "scanner process-tree proof failed"},
		{name: "temporary cleanup", kind: naabuLifecycleTemporaryCleanup, want: "naabu temporary directory cleanup failed"},
		{name: "target input cleanup", kind: naabuLifecycleInputCleanup, want: "naabu target input cleanup failed"},
		{name: "lease finalization", kind: naabuLifecycleIdentityFinalize, want: "scanner identity finalization failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctxErr := context.Canceled
			privateCause := errors.New("failed at /var/lib/edgewatch/tmp/scanner/run-private 192.0.2.9 setup_token=do-not-log")
			invocationErr := errors.Join(ctxErr, withNaabuLifecycleFailure(test.kind, privateCause))
			got := naabuCancellationError(ctxErr, invocationErr)
			if !errors.Is(got, context.Canceled) {
				t.Fatalf("sanitized cancellation error %v lost context.Canceled", got)
			}
			if !strings.Contains(got.Error(), test.want) {
				t.Fatalf("sanitized cancellation error %q does not identify lifecycle stage %q", got, test.want)
			}
			for _, forbidden := range []string{"/var/lib/edgewatch", "192.0.2.9", "setup_token", "do-not-log"} {
				if strings.Contains(got.Error(), forbidden) {
					t.Fatalf("sanitized cancellation error leaked %q: %v", forbidden, got)
				}
			}
		})
	}

	t.Run("a quarantined identity stays recognizable and out of the text", func(t *testing.T) {
		quarantined := &sandbox.IdentityQuarantinedError{UID: 60007, Err: errors.New("no proof for 192.0.2.9")}
		invocationErr := errors.Join(context.Canceled, withNaabuLifecycleFailure(naabuLifecycleIdentityFinalize, quarantined))
		got := naabuCancellationError(context.Canceled, invocationErr)
		var found *sandbox.IdentityQuarantinedError
		if !errors.Is(got, context.Canceled) || !errors.As(got, &found) || found.UID != 60007 {
			t.Fatalf("cancellation error = %v, want the cancellation and the quarantined identity", got)
		}
		if want := "naabu discovery canceled or timed out: context canceled; scanner identity finalization failed"; got.Error() != want {
			t.Fatalf("cancellation text = %q, want %q", got, want)
		}
	})

	t.Run("ordinary cancellation keeps its existing wording", func(t *testing.T) {
		got := naabuCancellationError(context.DeadlineExceeded, context.DeadlineExceeded)
		if !errors.Is(got, context.DeadlineExceeded) || strings.Contains(got.Error(), "lifecycle") {
			t.Fatalf("ordinary cancellation error = %v", got)
		}
	})
}

func TestRunNaabuSerializesStatusCallbacksAcrossOutputAndHeartbeat(t *testing.T) {
	script := "printf '%s\\n' '{\"ip\":\"192.0.2.1\",\"port\":22,\"protocol\":\"tcp\"}'\ni=0\nwhile [ \"$i\" -lt 500 ]; do\n  printf 'progress %s\\n' \"$i\" >&2\n  i=$((i + 1))\ndone\n"
	n := NewWithNaabu("missing-nmap", writeNaabuFixture(t, script))
	var active atomic.Int32
	var reentrant atomic.Bool
	var delayed atomic.Bool
	_, stderr, err := n.runNaabu(context.Background(), testNaabuOptions(), nil, []string{"192.0.2.1"}, func(invocationProgress) {
		if active.Add(1) != 1 {
			reentrant.Store(true)
		}
		defer active.Add(-1)
		if delayed.CompareAndSwap(false, true) {
			time.Sleep(1100 * time.Millisecond)
		}
	})
	if err != nil {
		t.Fatalf("runNaabu = %v (stderr %q)", err, stderr)
	}
	if reentrant.Load() {
		t.Fatal("Naabu status callback was entered concurrently")
	}
}

func TestRunNaabuRejectsInvalidProfileAndStartFailures(t *testing.T) {
	n := NewWithNaabu("missing-nmap", writeNaabuFixture(t, "exit 0\n"))
	if _, _, err := n.runNaabu(context.Background(), testNaabuOptions(), []string{"--script"}, []string{"192.0.2.1"}); err == nil || !IsConfigurationError(err) {
		t.Fatalf("invalid profile error = %v", err)
	}

	n.NaabuPath = filepath.Join(t.TempDir(), "does-not-exist")
	if _, _, err := n.runNaabu(context.Background(), testNaabuOptions(), nil, []string{"192.0.2.1"}); err == nil || !IsConfigurationError(err) {
		t.Fatalf("missing Naabu executable error = %v, want typed configuration failure", err)
	}
	// An empty path uses the fixed image path rather than the ambient PATH.
	n.NaabuPath = ""
	if _, _, err := n.runNaabu(context.Background(), testNaabuOptions(), nil, []string{"192.0.2.1"}); err == nil || !IsConfigurationError(err) {
		t.Fatalf("empty Naabu path error = %v, want typed configuration failure", err)
	}
}

func TestRunNaabuMissingExecutableReleasesUnusedReservation(t *testing.T) {
	helper, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		policy *sandbox.Policy
		want   string
	}{
		{
			name:   "Prepare failure before start",
			policy: sandbox.Detect(sandbox.Options{Mode: sandbox.ModeOff}).WithLandlock(helper, 6),
			want:   "scanner executable is unavailable",
		},
		{
			name:   "Start failure after Prepare succeeds",
			policy: sandbox.Detect(sandbox.Options{Mode: sandbox.ModeOff}),
			want:   "start scanner executable",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			n := NewWithNaabu("missing-nmap", filepath.Join(t.TempDir(), "missing-naabu"))
			n.SetSandbox(test.policy)
			lease := &trackedNaabuReservation{}
			n.reserveNaabuIdentityFunc = func(context.Context, *sandbox.Policy) (naabuIdentityReservation, error) {
				return lease, nil
			}

			_, _, err := n.runNaabu(context.Background(), testNaabuOptions(), nil, []string{"192.0.2.1"})
			if err == nil || !IsConfigurationError(err) || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("missing Naabu executable error = %v, want permanent failure containing %q", err, test.want)
			}
			if lease.finishCalls != 1 || !lease.released || lease.quarantined {
				t.Fatalf("unused identity finalization = %+v; want one clean release and no quarantine", lease)
			}
		})
	}
}

func TestNaabuTemporaryTargetFileFailureRemainsRetryable(t *testing.T) {
	missingDirectory := filepath.Join(t.TempDir(), "missing")
	t.Setenv("TMPDIR", missingDirectory)
	n := NewWithNaabu("missing-nmap", writeNaabuFixture(t, "exit 0\n"))
	_, _, err := n.runNaabu(context.Background(), testNaabuOptions(), nil, []string{"192.0.2.1"})
	if err == nil || IsConfigurationError(err) {
		t.Fatalf("temporary target-file error = %v, want untyped retryable failure", err)
	}
}

func TestRunNaabuProcessAndJSONFailures(t *testing.T) {
	n := NewWithNaabu("missing-nmap", writeNaabuFixture(t, "printf '%s\\n' 'not-json'\n"))
	if _, _, err := n.runNaabu(context.Background(), testNaabuOptions(), nil, []string{"192.0.2.1"}); err == nil || !strings.Contains(err.Error(), "parse naabu JSON") || IsConfigurationError(err) {
		t.Fatalf("malformed JSON error = %v", err)
	}

	n.NaabuPath = writeNaabuFixture(t, "printf '%s\\n' 'scanner failed' >&2\nexit 7\n")
	if _, stderr, err := n.runNaabu(context.Background(), testNaabuOptions(), nil, []string{"192.0.2.1"}); err == nil || !strings.Contains(stderr, "scanner failed") || IsConfigurationError(err) {
		t.Fatalf("process failure = %v (stderr %q)", err, stderr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	n.NaabuPath = writeNaabuFixture(t, "sleep 1\n")
	if _, _, err := n.runNaabu(ctx, testNaabuOptions(), nil, []string{"192.0.2.1"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error = %v", err)
	}
}

func TestRunNaabuDiagnosticOutputLimitFailsSafely(t *testing.T) {
	// Use a shell loop instead of allocating a large string in the test
	// process. The scanner's bounded stderr writer should terminate the child
	// and return a diagnostic-limit error.
	n := NewWithNaabu("missing-nmap", writeNaabuFixture(t, "while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\n' >&2; done\n"))
	_, stderr, err := n.runNaabu(context.Background(), testNaabuOptions(), nil, []string{"192.0.2.1"})
	if err == nil || !strings.Contains(err.Error(), "diagnostic output exceeded") {
		t.Fatalf("diagnostic limit error = %v (stderr bytes %d)", err, len(stderr))
	}
}

func TestNaabuDiscoveryValidationAndPartialResults(t *testing.T) {
	validTarget := resolvedTarget{Name: "192.0.2.1", Addresses: []string{"192.0.2.1"}}
	job := config.NormalizeJob(config.Job{
		Name: "discovery", Targets: []string{"192.0.2.1"}, MaxExpandedHosts: 1,
		TCP: &config.Protocol{Engine: config.EngineNaabuNmap, Naabu: &config.NaabuOptions{ScanType: "connect"}},
	})
	n := NewWithNaabu("missing-nmap", writeNaabuFixture(t, "exit 0\n"))
	if _, err := n.scanNaabuDiscoveryResolved(context.Background(), config.Job{}, []resolvedTarget{validTarget}, nil); err == nil || !IsConfigurationError(err) {
		t.Fatalf("missing TCP discovery error = %v", err)
	}
	if _, err := n.scanNaabuDiscoveryResolved(context.Background(), job, []resolvedTarget{{Name: "empty"}}, nil); err == nil || !strings.Contains(err.Error(), "no effective targets") {
		t.Fatalf("empty target discovery error = %v", err)
	}
	invalidOptions := job
	invalidOptions.TCP.Naabu.Rate = 100_001
	if _, err := n.scanNaabuDiscoveryResolved(context.Background(), invalidOptions, []resolvedTarget{validTarget}, nil); err == nil || !strings.Contains(err.Error(), "rate") {
		t.Fatalf("invalid options discovery error = %v", err)
	}
	job.TCP.Naabu.Rate = 1000
	if _, err := n.scanNaabuDiscoveryResolved(context.Background(), job, []resolvedTarget{validTarget}, nil); err != nil {
		// The fixture above is intentionally empty: no discoveries are still a
		// successful full-range result, exercising the zero-port path.
		t.Fatalf("empty JSONL discovery = %v", err)
	}

	falseAlive := job
	falseAlive.AssumeAlive = boolPtr(false)
	if _, err := n.scanNaabuDiscoveryResolved(context.Background(), falseAlive, []resolvedTarget{validTarget}, nil); err == nil || !strings.Contains(err.Error(), "connect mode requires assume_alive") {
		t.Fatalf("connect host discovery error = %v", err)
	}

	for _, test := range []struct {
		name string
		line string
		want string
	}{
		{name: "invalid address", line: `{"ip":"not-an-ip","port":22}`, want: "invalid address"},
		{name: "unexpected address", line: `{"ip":"192.0.2.2","port":22}`, want: "unexpected address"},
		{name: "invalid port", line: `{"ip":"192.0.2.1","port":0}`, want: "invalid port"},
		{name: "non tcp", line: `{"ip":"192.0.2.1","port":22,"protocol":"udp"}`, want: "non-TCP protocol"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := writeNaabuFixture(t, "printf '%s\\n' '"+test.line+"'\n")
			scanner := NewWithNaabu("missing-nmap", path)
			_, err := scanner.scanNaabuDiscoveryResolved(context.Background(), job, []resolvedTarget{validTarget}, nil)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("discovery error = %v, want %q", err, test.want)
			}
		})
	}

	failingScanner := NewWithNaabu("missing-nmap", writeNaabuFixture(t, "printf '%s\\n' 'scanner failed' >&2\nexit 7\n"))
	if _, err := failingScanner.scanNaabuDiscoveryResolved(context.Background(), job, []resolvedTarget{validTarget}, nil); err == nil || IsConfigurationError(err) {
		t.Fatalf("Naabu discovery process failure = %v, want retryable error", err)
	}
}

func TestNaabuPipelineResolvedReportsEmptyDiscoveryAndUDPFallback(t *testing.T) {
	targets := []resolvedTarget{
		{Name: "edge.example", ConfiguredTarget: "edge.example", Addresses: []string{"192.0.2.2", "192.0.2.1"}, Aggregate: true, Hostname: true},
	}
	job := config.NormalizeJob(config.Job{
		Name: "empty-pipeline", Targets: []string{"edge.example"}, MaxExpandedHosts: 2,
		TCP: &config.Protocol{Engine: config.EngineNaabuNmap, Naabu: &config.NaabuOptions{ScanType: "connect", AddressBatchSize: 1}},
	})
	n := NewWithNaabu("missing-nmap", writeNaabuFixture(t, "exit 0\n"))
	var progress []Progress
	snapshot, err := n.scanNaabuPipelineResolved(context.Background(), job, targets, func(update Progress) { progress = append(progress, update) })
	if err != nil {
		t.Fatalf("empty pipeline = %v", err)
	}
	if len(snapshot.Hosts) != 2 || len(snapshot.Units) != 1 || len(snapshot.Units[0].Addresses) != 2 {
		t.Fatalf("empty pipeline snapshot = %#v", snapshot)
	}
	if len(progress) == 0 || progress[len(progress)-1].Phase != "complete" {
		t.Fatalf("pipeline progress = %#v", progress)
	}
	for _, host := range snapshot.Hosts {
		if host.Status != "unknown" || host.StatusReason != "scan-complete" || len(host.Protocols) != 1 || host.Protocols[0].ScannedPortCount != 65535 {
			t.Fatalf("empty discovery host = %#v", host)
		}
	}

	noTCP, err := n.scanNaabuPipelineResolved(context.Background(), config.Job{}, targets, nil)
	if err != nil || len(noTCP.Units) != 0 || len(noTCP.Hosts) != 0 {
		t.Fatalf("no-TCP pipeline fallback = %#v, %v", noTCP, err)
	}
}

func TestNaabuPipelineProcessFailureRemainsRetryable(t *testing.T) {
	job := config.NormalizeJob(config.Job{
		Name: "failed-pipeline", Targets: []string{"192.0.2.1"}, MaxExpandedHosts: 1,
		TCP: &config.Protocol{Engine: config.EngineNaabuNmap, Ports: "1-65535", Naabu: &config.NaabuOptions{ScanType: "connect"}},
	})
	targets := []resolvedTarget{{Name: "192.0.2.1", Addresses: []string{"192.0.2.1"}}}
	n := NewWithNaabu("missing-nmap", writeNaabuFixture(t, "printf '%s\\n' 'scanner failed' >&2\nexit 7\n"))
	if _, err := n.scanNaabuPipelineResolved(context.Background(), job, targets, nil); err == nil || IsConfigurationError(err) {
		t.Fatalf("Naabu pipeline process failure = %v, want retryable error", err)
	}
}

func TestNaabuPipelinePlanningTypesConfigurationFailures(t *testing.T) {
	n := New("missing-nmap")
	if _, err := n.planNaabuPipeline(context.Background(), config.Job{}, nil); err == nil || !IsConfigurationError(err) {
		t.Fatalf("missing TCP Naabu plan error = %v", err)
	}
	invalidOptions := config.Job{TCP: &config.Protocol{Naabu: &config.NaabuOptions{ScanType: "connect", Rate: 100_001}}}
	if _, err := n.planNaabuPipeline(context.Background(), invalidOptions, []resolvedTarget{{Name: "192.0.2.1", Addresses: []string{"192.0.2.1"}}}); err == nil || !IsConfigurationError(err) {
		t.Fatalf("invalid Naabu options plan error = %v", err)
	}
	noTargets := config.Job{TCP: &config.Protocol{Naabu: &config.NaabuOptions{ScanType: "connect"}}}
	if _, err := n.planNaabuPipeline(context.Background(), noTargets, []resolvedTarget{{Name: "empty"}}); err == nil || !IsConfigurationError(err) {
		t.Fatalf("empty Naabu target plan error = %v", err)
	}
}

func TestNaabuPipelineBudgetAllowsEnrichmentAtLimit(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "nmap-ran")
	naabuPath := filepath.Join(dir, "naabu")
	if err := os.WriteFile(naabuPath, []byte("#!/bin/sh\nprintf '%s\\n' '{\"ip\":\"192.0.2.1\",\"port\":22,\"protocol\":\"tcp\"}'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	nmapPath := filepath.Join(dir, "nmap")
	if err := os.WriteFile(nmapPath, []byte("#!/bin/sh\ntouch "+marker+"\nprintf '%s' '"+sampleXMLSinglePort+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	n := NewWithNaabu(nmapPath, naabuPath)
	job := config.NormalizeJob(config.Job{
		Name: "budget-at-limit", Targets: []string{"192.0.2.1"}, MaxExpandedHosts: 1,
		TCP: &config.Protocol{Engine: config.EngineNaabuNmap, Ports: "1-65535", Naabu: &config.NaabuOptions{ScanType: "connect"}},
	})
	var checks [][2]int64
	snapshot, err := n.ScanWithProgressBudget(context.Background(), job, nil, func(discovery, enrichment int64) error {
		checks = append(checks, [2]int64{discovery, enrichment})
		return nil
	})
	if err != nil {
		t.Fatalf("budgeted pipeline at limit = %v", err)
	}
	if len(snapshot.Units) != 1 || !slices.Equal(checks, [][2]int64{{65535, 0}, {65535, 1}}) {
		t.Fatalf("budget checks = %#v, snapshot units = %#v", checks, snapshot.Units)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("Nmap enrichment was not invoked at the budget limit: %v", err)
	}
}

func TestNaabuPipelineBudgetRejectsEnrichmentBeforeNmap(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "nmap-ran")
	naabuPath := filepath.Join(dir, "naabu")
	naabuScript := "#!/bin/sh\nprintf '%s\\n' '{\"ip\":\"192.0.2.1\",\"port\":22,\"protocol\":\"tcp\"}' '{\"ip\":\"192.0.2.2\",\"port\":22,\"protocol\":\"tcp\"}'\n"
	if err := os.WriteFile(naabuPath, []byte(naabuScript), 0o700); err != nil {
		t.Fatal(err)
	}
	nmapPath := filepath.Join(dir, "nmap")
	if err := os.WriteFile(nmapPath, []byte("#!/bin/sh\ntouch "+marker+"\nexit 99\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	n := NewWithNaabu(nmapPath, naabuPath)
	n.Resolver = fakeResolver{ips: []net.IP{net.ParseIP("192.0.2.2"), net.ParseIP("192.0.2.1")}}
	job := config.NormalizeJob(config.Job{
		Name: "budget-over", Targets: []string{"edge.example"}, MaxExpandedHosts: 2,
		TCP: &config.Protocol{Engine: config.EngineNaabuNmap, Ports: "1-65535", Naabu: &config.NaabuOptions{ScanType: "connect"}},
	})
	budgetErr := errors.New("enrichment budget exceeded")
	var checks [][2]int64
	_, err := n.ScanWithProgressBudget(context.Background(), job, nil, func(discovery, enrichment int64) error {
		checks = append(checks, [2]int64{discovery, enrichment})
		if enrichment > 1 {
			return budgetErr
		}
		return nil
	})
	if !errors.Is(err, budgetErr) {
		t.Fatalf("over-budget pipeline error = %v", err)
	}
	if !slices.Equal(checks, [][2]int64{{2 * 65535, 0}, {2 * 65535, 2}}) {
		t.Fatalf("over-budget checks = %#v", checks)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("Nmap enrichment started despite budget rejection (stat error %v)", statErr)
	}
}

// The direct path resolves DNS again, so the discovery work it is about to
// run is checked before Naabu starts, not only the later enrichment.
func TestNaabuPipelineBudgetRejectsResolvedDiscoveryBeforeNaabu(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "naabu-ran")
	naabuPath := filepath.Join(dir, "naabu")
	if err := os.WriteFile(naabuPath, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	n := NewWithNaabu(filepath.Join(dir, "missing-nmap"), naabuPath)
	n.Resolver = fakeResolver{ips: []net.IP{net.ParseIP("192.0.2.2"), net.ParseIP("192.0.2.1")}}
	job := config.NormalizeJob(config.Job{
		Name: "discovery-over", Targets: []string{"edge.example"}, MaxExpandedHosts: 2,
		TCP: &config.Protocol{Engine: config.EngineNaabuNmap, Ports: "1-65535", Naabu: &config.NaabuOptions{ScanType: "connect"}},
		UDP: &config.Protocol{Ports: "53"},
	})
	budgetErr := errors.New("discovery budget exceeded")
	var checks [][2]int64
	_, err := n.ScanWithProgressBudget(context.Background(), job, nil, func(discovery, nmapProbes int64) error {
		checks = append(checks, [2]int64{discovery, nmapProbes})
		return budgetErr
	})
	if !errors.Is(err, budgetErr) || !slices.Equal(checks, [][2]int64{{2 * 65535, 2}}) {
		t.Fatalf("resolved discovery budget = %v, checks %#v", err, checks)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("Naabu started despite budget rejection (stat error %v)", statErr)
	}
}

func TestNmapScanBudgetChecksResolvedWorkBeforeNmap(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "nmap-ran")
	nmapPath := filepath.Join(dir, "nmap")
	if err := os.WriteFile(nmapPath, []byte("#!/bin/sh\ntouch "+marker+"\nprintf '%s' '"+sampleXML+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	n := New(nmapPath)
	n.Resolver = fakeResolver{ips: []net.IP{net.ParseIP("192.0.2.2"), net.ParseIP("192.0.2.1")}}
	job := config.NormalizeJob(config.Job{
		Name: "nmap-budget", Targets: []string{"edge.example"}, MaxExpandedHosts: 2,
		TCP: &config.Protocol{Engine: config.EngineNmap, Ports: "1-5", Mode: "connect", ServiceDetection: true},
		UDP: &config.Protocol{Ports: "53"},
	})
	budgetErr := errors.New("nmap budget exceeded")
	var checks [][2]int64
	check := func(discovery, nmapProbes int64) error {
		checks = append(checks, [2]int64{discovery, nmapProbes})
		return budgetErr
	}
	if _, err := n.ScanWithProgressBudget(context.Background(), job, nil, check); !errors.Is(err, budgetErr) {
		t.Fatalf("resolved Nmap budget error = %v", err)
	}
	// Two addresses: five TCP ports with service detection count twice, plus
	// one UDP port.
	if !slices.Equal(checks, [][2]int64{{0, 2*5*2 + 2}}) {
		t.Fatalf("resolved Nmap budget checks = %#v", checks)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("Nmap started despite budget rejection (stat error %v)", statErr)
	}
	checks = nil
	if _, err := n.ScanWithProgressBudget(context.Background(), job, nil, func(discovery, nmapProbes int64) error {
		checks = append(checks, [2]int64{discovery, nmapProbes})
		return nil
	}); err != nil {
		t.Fatalf("Nmap scan within budget = %v", err)
	}
	if len(checks) != 1 {
		t.Fatalf("Nmap scan within budget checked %d times, want once", len(checks))
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatalf("Nmap did not run within the budget: %v", statErr)
	}
}

func boolPtr(value bool) *bool { return &value }
