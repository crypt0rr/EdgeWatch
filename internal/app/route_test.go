package app

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/scanner"
)

// The scanner scans every address unless the application installs the check.
func TestApplicationInstallsRouteCheck(t *testing.T) {
	t.Parallel()
	a, _ := newLifecycleTestApp(t, nil, nil)
	b, err := New(a.Config, a.Store, "missing-nmap", a.Logger)
	if err != nil {
		t.Fatal(err)
	}
	nmap, ok := b.Scanner.(*scanner.Nmap)
	if !ok {
		t.Fatalf("scanner = %T", b.Scanner)
	}
	if reflect.ValueOf(nmap).Elem().FieldByName("routeCheck").IsNil() {
		t.Fatal("the application installed no route check")
	}
}

// interruptedNmap reports 22 and 60000 open on its address. While the file
// interrupt exists, it scans only the work unit with port 22.
const interruptedNmap = `#!/bin/sh
dir="${0%/*}"
scope=''
address=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    -p) scope="$2"; shift ;;
    -*) ;;
    *.*.*.*) address="$1" ;;
  esac
  shift
done
case "$scope" in
  1-*) port=22 ;;
  *)
    port=60000
    if [ -f "$dir/interrupt" ]; then echo "connection reset" >&2; exit 1; fi ;;
esac
printf '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="%s" addrtype="ipv4"/><ports><port protocol="tcp" portid="%s"><state state="open"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>' "$address" "$port"
`

// A broad cycle pauses after its first work unit, and the host has lost its
// route when the cycle resumes. The remaining ports were not scanned, so the
// scan neither becomes a baseline nor reports closed ports, although its
// first part succeeded.
func TestResumedCycleWithoutRouteIsIncomplete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a, db := newLifecycleTestApp(t, nil, nil)
	dir := t.TempDir()
	path := filepath.Join(dir, "nmap")
	if err := os.WriteFile(path, []byte(interruptedNmap), 0o700); err != nil {
		t.Fatal(err)
	}
	interrupt := filepath.Join(dir, "interrupt")
	sc := scanner.New(path)
	var unrouted atomic.Bool
	sc.SetRouteCheck(func(string) bool { return !unrouted.Load() })
	a.Scanner = sc

	job := lifecycleJob("resumed-without-route")
	job.TCP.Ports = "1-65535"
	record, err := defaultTenant(db).CreateJob(ctx, config.NormalizeJob(job))
	if err != nil {
		t.Fatal(err)
	}
	// run pauses a cycle after its first unit and resumes it.
	run := func(routed bool) (model.Scan, []model.Event) {
		t.Helper()
		unrouted.Store(false)
		if err := os.WriteFile(interrupt, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		paused, _, err := a.RunJobRecord(ctx, record)
		if err == nil || paused.CycleStatus != "paused" || paused.CompletedUnits == 0 || paused.CompletedUnits == paused.TotalUnits {
			t.Fatalf("interrupted attempt = %#v, %v", paused, err)
		}
		if err := os.Remove(interrupt); err != nil {
			t.Fatal(err)
		}
		unrouted.Store(!routed)
		resumed, events, err := a.RunJobRecord(ctx, record)
		if err != nil || resumed.CycleID != paused.CycleID || resumed.CycleStatus != "completed" {
			t.Fatalf("resumed attempt = %#v, %v", resumed, err)
		}
		return resumed, events
	}
	baselinePorts := func() int {
		t.Helper()
		state, err := defaultTenant(db).RuntimeState(ctx, record.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(state.Incidents) != 0 {
			t.Fatalf("incidents = %#v", state.Incidents)
		}
		if state.Baseline == nil {
			return 0
		}
		return len(state.Baseline.Units[0].Ports)
	}
	const want = "Scan incomplete: no network route to 192.0.2.1"
	requireIncomplete := func(scan model.Scan, events []model.Event) {
		t.Helper()
		if scan.Status != "incomplete" || scan.Error != want || len(scan.Changes) != 0 {
			t.Fatalf("scan status %q error %q changes %#v, want incomplete %q", scan.Status, scan.Error, scan.Changes, want)
		}
		for _, event := range events {
			if strings.HasPrefix(event.Type, "changes-") || strings.HasPrefix(event.Type, "baseline-") {
				t.Fatalf("event = %#v", event)
			}
		}
	}

	requireIncomplete(run(false))
	if ports := baselinePorts(); ports != 0 {
		t.Fatalf("an incomplete scan established a baseline with %d ports", ports)
	}
	if scan, _ := run(true); scan.Status != "success" {
		t.Fatalf("scan with a route = %q %q", scan.Status, scan.Error)
	}
	if ports := baselinePorts(); ports != 2 {
		t.Fatalf("baseline has %d ports, want 2", ports)
	}
	requireIncomplete(run(false))
	if ports := baselinePorts(); ports != 2 {
		t.Fatalf("baseline has %d ports, want 2", ports)
	}
}
