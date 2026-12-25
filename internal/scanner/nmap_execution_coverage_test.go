package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/sandbox"
)

type failingResolver struct{ err error }

func (r failingResolver) LookupIP(context.Context, string, string) ([]net.IP, error) {
	return nil, r.err
}

func TestRunScannerVersionProbeKillsChildWhenOutputLimitExceeded(t *testing.T) {
	for _, stream := range []string{"stdout", "stderr"} {
		t.Run(stream, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "finished")
			redirect := ""
			if stream == "stderr" {
				redirect = " >&2"
			}
			script := "i=0\nwhile [ \"$i\" -lt 2 ]; do\n  printf '%65536s' x" + redirect + "\n  i=$((i + 1))\ndone\nsleep 1\ntouch " + marker + "\n"
			path := filepath.Join(t.TempDir(), "scanner")
			if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
				t.Fatal(err)
			}
			_, err := runScannerVersionProbe(context.Background(), path, nil, "--version")
			if err == nil || !strings.Contains(err.Error(), "scanner version output exceeded") {
				t.Fatalf("oversized %s error = %v", stream, err)
			}
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Fatalf("version-probe child reached post-output marker (stat error %v)", statErr)
			}
		})
	}
}

func TestNmapInvocationRejectsInvalidProgressPollIntervalBeforeChangingCommand(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Nanosecond} {
		t.Run(interval.String(), func(t *testing.T) {
			cmd := exec.Command("/usr/bin/nmap", "-n", "192.0.2.1")
			pathBefore := cmd.Path
			argsBefore := append([]string(nil), cmd.Args...)
			_, _, err := runNmapInvocationWithProgressPollInterval(context.Background(), cmd, nil, "", nil, nil, interval, nil)
			if err == nil || err.Error() != "nmap progress poll interval must be greater than zero" {
				t.Fatalf("runNmapInvocationWithProgressPollInterval() = %v, want invalid-interval error", err)
			}
			if cmd.Path != pathBefore || !reflect.DeepEqual(cmd.Args, argsBefore) || cmd.Process != nil || cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil {
				t.Fatalf("invalid interval changed command before start: path=%q args=%q process=%v", cmd.Path, cmd.Args, cmd.Process)
			}
		})
	}
}

func TestCancellationErrorKeepsTheQuarantinedIdentity(t *testing.T) {
	canceled := fmt.Errorf("scan timed out or cancelled: %w", context.DeadlineExceeded)
	quarantined := &sandbox.IdentityQuarantinedError{UID: 60007, Err: errors.New("no cleanup proof")}
	got := cancellationError(canceled, errors.Join(context.DeadlineExceeded, quarantined.Err, quarantined))
	var found *sandbox.IdentityQuarantinedError
	if !errors.Is(got, context.DeadlineExceeded) || !errors.As(got, &found) || found != quarantined {
		t.Fatalf("cancellation error = %v, want the timeout and the quarantined identity", got)
	}
	if got.Error() != canceled.Error() {
		t.Fatalf("cancellation text = %q, want %q", got, canceled)
	}
	for _, invocationErr := range []error{nil, context.DeadlineExceeded} {
		if got := cancellationError(canceled, invocationErr); got != canceled {
			t.Fatalf("cancellation error for %v = %v, want it unchanged", invocationErr, got)
		}
	}
}

func TestScannerVersionProbeRunsThroughLandlockHelper(t *testing.T) {
	dir := t.TempDir()
	probePath := filepath.Join(dir, "nmap")
	if err := os.WriteFile(probePath, []byte("#!/bin/sh\nprintf '%s\\n' 'Nmap version 7.98' 'naabu v2.6.1'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	argsPath := filepath.Join(dir, "sandbox-args")
	helperPath := filepath.Join(dir, "sandbox-exec")
	helper := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsPath + "\nwhile [ \"$#\" -gt 0 ] && [ \"$1\" != \"--\" ]; do shift; done\n[ \"$#\" -gt 0 ] || exit 2\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(helperPath, []byte(helper), 0o700); err != nil {
		t.Fatal(err)
	}
	policy := (*sandbox.Policy)(nil).WithLandlock(helperPath, 6)
	n := New(probePath)
	n.NaabuPath = probePath
	n.SetSandbox(policy)
	assertHelperArgs := func(versionFlag string) {
		t.Helper()
		got, err := os.ReadFile(argsPath)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{sandbox.ExecCommand, "--profile", "scanner", "--files", "0", "--", probePath, versionFlag}
		if lines := strings.Split(strings.TrimSpace(string(got)), "\n"); !reflect.DeepEqual(lines, want) {
			t.Fatalf("sandbox helper argv = %#v, want %#v", lines, want)
		}
	}
	if got := n.Version(context.Background()); got != "Nmap version 7.98" {
		t.Fatalf("sandboxed Nmap version = %q", got)
	}
	assertHelperArgs("--version")
	if got := n.NaabuVersion(context.Background()); got != "2.6.1" {
		t.Fatalf("sandboxed Naabu version = %q", got)
	}
	assertHelperArgs("-version")
}

func TestNmapTargetExclusionsAndVersions(t *testing.T) {
	n := New("missing-nmap")
	if err := n.SetTargetExclusions(nil); err != nil {
		t.Fatal(err)
	}
	if got := n.excludedNetwork(nil); got != "invalid-address" {
		t.Fatalf("nil exclusion reason = %q", got)
	}
	if got := n.excludedNetwork(net.ParseIP("0.0.0.0")); got != "unspecified" {
		t.Fatalf("unspecified exclusion reason = %q", got)
	}
	if err := n.SetTargetExclusions([]string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	if got := n.excludedNetwork(net.ParseIP("192.0.2.5")); got != "192.0.2.0/24" {
		t.Fatalf("configured exclusion reason = %q", got)
	}
	if got := n.excludedNetwork(net.ParseIP("198.51.100.5")); got != "" {
		t.Fatalf("allowed address reason = %q", got)
	}
	if err := n.SetTargetExclusions([]string{"not-a-network"}); err == nil {
		t.Fatal("invalid target exclusion accepted")
	}

	dir := t.TempDir()
	versionPath := filepath.Join(dir, "naabu-version")
	if err := os.WriteFile(versionPath, []byte("#!/bin/sh\nprintf '%s\\n' '[INF] Current Version: 2.6.1'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	n.NaabuPath = versionPath
	if got := n.NaabuVersion(context.Background()); got != "2.6.1" {
		t.Fatalf("marker Naabu version = %q", got)
	}
	fallbackPath := filepath.Join(dir, "naabu-fallback")
	if err := os.WriteFile(fallbackPath, []byte("#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then exit 1; fi\nprintf '%s\\n' 'naabu v2.6.2'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	n.NaabuPath = fallbackPath
	if got := n.NaabuVersion(context.Background()); got != "2.6.2" {
		t.Fatalf("fallback Naabu version = %q", got)
	}
	badPath := filepath.Join(dir, "naabu-invalid")
	if err := os.WriteFile(badPath, []byte("#!/bin/sh\nprintf '%s\\n' 'banner only'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	n.NaabuPath = badPath
	if got := n.NaabuVersion(context.Background()); got != "unknown" {
		t.Fatalf("invalid Naabu version = %q", got)
	}
	n.NaabuPath = filepath.Join(dir, "missing")
	if got := n.NaabuVersion(context.Background()); got != "unknown" {
		t.Fatalf("missing Naabu version = %q", got)
	}
	if got := n.Version(context.Background()); got != "unknown" {
		t.Fatalf("missing Nmap version = %q", got)
	}
}

func TestNmapMissingExecutableIsTypedConfigurationFailure(t *testing.T) {
	n := New(filepath.Join(t.TempDir(), "missing-nmap"))
	_, err := n.scanProtocolBatchDetailedProgress(context.Background(), []resolvedTarget{{Name: "192.0.2.1", Addresses: []string{"192.0.2.1"}}}, "tcp", config.Protocol{Ports: "443", Mode: "connect"}, "balanced", true, nil)
	if err == nil || !IsConfigurationError(err) {
		t.Fatalf("missing Nmap executable error = %v, want typed configuration failure", err)
	}
}

func TestExecutableStartErrorTypesOnlyPermanentCommandFailures(t *testing.T) {
	const executable = "/usr/bin/nmap"
	if got := ExecutableStartError(executable, nil); got != nil {
		t.Fatalf("ExecutableStartError(nil) = %v, want nil", got)
	}
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "permission denied for executable", err: &os.PathError{Op: "fork/exec", Path: executable, Err: syscall.EACCES}, want: true},
		{name: "temporary process resource failure", err: &os.PathError{Op: "fork/exec", Path: executable, Err: syscall.EAGAIN}, want: false},
		{name: "permission failure for another path", err: &os.PathError{Op: "open", Path: "/dev/ptmx", Err: syscall.EACCES}, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := IsConfigurationError(ExecutableStartError(executable, test.err)); got != test.want {
				t.Fatalf("ExecutableStartError(%v) typed = %t, want %t", test.err, got, test.want)
			}
		})
	}
}

func TestScannerPlanTypesStaticValidationButNotResolverFailures(t *testing.T) {
	n := New("missing-nmap")
	invalidPorts := config.Job{Targets: []string{"192.0.2.1"}, MaxExpandedHosts: 1, TCP: &config.Protocol{Ports: "70000", Mode: "connect"}}
	if _, err := n.Plan(context.Background(), invalidPorts); err == nil || !IsConfigurationError(err) {
		t.Fatalf("invalid port plan error = %v, want typed configuration failure", err)
	}

	n.Resolver = failingResolver{err: errors.New("permission denied by upstream resolver")}
	dnsFailure := config.Job{Targets: []string{"scan.example"}, MaxExpandedHosts: 1, TCP: &config.Protocol{Ports: "443", Mode: "connect"}}
	if _, err := n.Plan(context.Background(), dnsFailure); err == nil || IsConfigurationError(err) {
		t.Fatalf("resolver runtime error = %v, want untyped retryable failure", err)
	}
}

func TestMalformedNmapOutputIsNotTypedConfigurationFailure(t *testing.T) {
	if _, err := parseXML([]byte("<nmaprun>"), "tcp", false); err == nil || IsConfigurationError(err) {
		t.Fatalf("malformed Nmap output error = %v, want untyped parse failure", err)
	}
}

func TestNmapOutputBoundariesAndProgressWriters(t *testing.T) {
	if got, err := nmapXMLOutputExceeded("missing.xml", 0); err != nil || got {
		t.Fatalf("zero limit output check = %v, %v", got, err)
	}
	if _, err := nmapXMLOutputExceeded("missing.xml", 1); err == nil {
		t.Fatal("missing XML output did not fail stat")
	}
	path := filepath.Join(t.TempDir(), "small.xml")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if exceeded, err := nmapXMLOutputExceeded(path, 3); err != nil || exceeded {
		t.Fatalf("exact XML output check = %v, %v", exceeded, err)
	}
	if exceeded, err := nmapXMLOutputExceeded(path, 2); err != nil || !exceeded {
		t.Fatalf("oversized XML output check = %v, %v", exceeded, err)
	}

	cmd := exec.Command("nmap", "--reason")
	if got, release, err := prepareNmapXMLOutput(cmd, nil, ""); err != nil || got != "" || cmd.Args[1] != "--reason" {
		t.Fatalf("command without XML output = %q, %v, %#v", got, err, cmd.Args)
	} else {
		release()
	}
	cmd = exec.Command("nmap", "-oX", "-")
	path, release, err := prepareNmapXMLOutput(cmd, nil, "")
	if err != nil || path == "" || cmd.Args[2] != path || len(cmd.ExtraFiles) != 0 {
		t.Fatalf("command XML output rewrite = %q, %v, %#v", path, err, cmd.Args)
	}
	release()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("prepared XML path missing: %v", err)
	}
	_ = os.Remove(path)

	var lines []string
	var exceeded atomic.Int32
	writer := &progressOutputWriter{limit: 12, emit: func(line string) { lines = append(lines, line) }, onExceeded: func() { exceeded.Add(1) }}
	if count, err := writer.Write([]byte("first\r\nsecond\rthird")); err != nil || count != len("first\r\nsecond\rthird") {
		t.Fatalf("progress write = %d, %v", count, err)
	}
	writer.Flush()
	_, _ = writer.Write([]byte("overflow"))
	_, _ = writer.Write([]byte("again"))
	if exceeded.Load() != 1 || !strings.Contains(writer.String(), "first") || len(lines) < 2 {
		t.Fatalf("bounded writer = lines=%#v output=%q exceeded=%d", lines, writer.String(), exceeded.Load())
	}
	if !reflect.DeepEqual(writer.Bytes(), []byte(writer.String())) {
		t.Fatal("Bytes and String disagree")
	}
	var noLimit progressOutputWriter
	_, _ = noLimit.Write([]byte("complete\n"))
	if noLimit.String() != "complete\n" {
		t.Fatalf("unbounded writer = %q", noLimit.String())
	}
}

func TestNmapProgressParserAndCappedFiles(t *testing.T) {
	parser := &nmapXMLProgressParser{}
	parser.feed([]byte(strings.Repeat("x", 100)), nil)
	parser.feed([]byte("<taskprogress percent=\"-1\"/>"), func(string, float64) {})
	parser.feed([]byte("<taskprogress percent=\"101\"/>"), func(string, float64) {})
	parser.feed([]byte("<taskprogress task=\" \" percent=\"50\"/>"), func(line string, fraction float64) {
		if !strings.Contains(line, "Nmap progress") || fraction != 0.5 {
			t.Errorf("blank task progress = %q, %v", line, fraction)
		}
	})
	parser.feed([]byte("<taskprogress bad='unterminated"), nil)
	parser.feed([]byte(strings.Repeat("y", 5000)), nil)

	path := filepath.Join(t.TempDir(), "read.xml")
	if err := os.WriteFile(path, []byte("small"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, exceeded, err := readCappedFile(path, 16)
	if err != nil || exceeded || string(data) != "small" {
		t.Fatalf("small capped read = %q, %v, %v", data, exceeded, err)
	}
	if _, _, err := readCappedFile("missing.xml", 16); err == nil {
		t.Fatal("missing capped file did not fail")
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("z", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	data, exceeded, err = readCappedFile(path, 8)
	if err != nil || !exceeded || len(data) != 8 {
		t.Fatalf("oversized capped read = len %d, %v, %v", len(data), exceeded, err)
	}

	if err := pollNmapXMLProgress("missing.xml", &nmapXMLProgressParser{}, nil); err == nil {
		t.Fatal("missing progress file did not fail")
	}
	progressPath := filepath.Join(t.TempDir(), "progress.xml")
	if err := os.WriteFile(progressPath, []byte("<taskprogress task=\"scan\" percent=\"25\"/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &nmapXMLProgressParser{offset: 100}
	var output string
	if err := pollNmapXMLProgress(progressPath, p, func(line string, _ float64) { output = line }); err != nil {
		t.Fatal(err)
	}
	if output == "" || p.offset == 0 {
		t.Fatalf("progress poll did not reset/read file: output=%q offset=%d", output, p.offset)
	}
}

func TestNmapScanWithProgressResolutionAndCancellationFailures(t *testing.T) {
	n := New("missing-nmap")
	n.Resolver = failingResolver{err: errors.New("resolver unavailable")}
	job := config.NormalizeJob(config.Job{Name: "resolution", Targets: []string{"edge.example"}, TCP: &config.Protocol{Ports: "443", Mode: "connect"}})
	if _, err := n.ScanWithProgress(context.Background(), job, nil); err == nil || !strings.Contains(err.Error(), "resolver unavailable") {
		t.Fatalf("resolution failure = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n.Resolver = fakeResolver{[]net.IP{net.ParseIP("192.0.2.1")}}
	if _, err := n.ScanWithProgress(ctx, job, nil); err == nil {
		t.Fatal("canceled scan unexpectedly succeeded")
	}
	if _, err := n.ScanWithProgress(context.Background(), config.Job{Targets: []string{"192.0.2.1"}}, nil); err != nil {
		t.Fatalf("job without protocols should be an empty success: %v", err)
	}
}

func TestNmapServiceAndNSESummaryHelpers(t *testing.T) {
	type serviceEvidence struct {
		Name       string   `xml:"name,attr"`
		Product    string   `xml:"product,attr"`
		Version    string   `xml:"version,attr"`
		Extra      string   `xml:"extrainfo,attr"`
		Method     string   `xml:"method,attr"`
		Confidence int      `xml:"conf,attr"`
		Tunnel     string   `xml:"tunnel,attr"`
		OSType     string   `xml:"ostype,attr"`
		DeviceType string   `xml:"devicetype,attr"`
		CPES       []string `xml:"cpe"`
	}
	if hasServiceEvidence(serviceEvidence{}) {
		t.Fatal("empty service reported as evidence")
	}
	if !hasServiceEvidence(serviceEvidence{Name: "ssh"}) {
		t.Fatal("named service missing evidence")
	}
	for _, test := range []struct{ id, output, want string }{
		{"", "", ""}, {"http", "", "http"}, {"", "hello\nworld", "hello world"}, {"http", "hello", "http: hello"},
	} {
		got, err := summarizeNSEOutputContext(context.Background(), test.id, test.output)
		if err != nil {
			t.Errorf("summarizeNSEOutputContext(%q,%q): %v", test.id, test.output, err)
		} else if got != test.want {
			t.Errorf("summarizeNSEOutputContext(%q,%q) = %q, want %q", test.id, test.output, got, test.want)
		}
	}
	got, err := summarizeNSEOutputContext(context.Background(), "long", strings.Repeat("x", 600))
	if err != nil || len(got) != maxScannerMetadataBytes || !strings.HasSuffix(got, "…") {
		t.Fatalf("long NSE summary length = %d (%q)", len(got), got)
	}
}
