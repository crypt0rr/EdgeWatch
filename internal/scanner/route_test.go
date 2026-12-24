package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
)

const (
	routedV4   = "192.0.2.10"
	unroutedV6 = "2001:db8::10"
)

// routeScanner is a scanner with a fake Nmap and Naabu that report the open
// ports of the files in open/, named after the addresses, and log the
// addresses that each invocation scans.
type routeScanner struct {
	*Nmap
	t   *testing.T
	dir string
}

const fakeRouteNmap = `#!/bin/sh
dir="${0%/*}"
scope=''
printf '<?xml version="1.0"?><nmaprun>'
line=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    -p) scope=",$2,"; shift ;;
    -*) ;;
    *.*.*.*|*:*)
      line="$line $1"
      case "$1" in *:*) family=ipv6 ;; *) family=ipv4 ;; esac
      printf '<host><status state="up"/><address addr="%s" addrtype="%s"/><ports>' "$1" "$family"
      if [ -f "$dir/open/$1" ]; then
        for port in $(cat "$dir/open/$1"); do
          case "$scope" in *",$port,"*) printf '<port protocol="tcp" portid="%s"><state state="open" reason="syn-ack"/></port>' "$port" ;; esac
        done
      fi
      printf '</ports></host>' ;;
  esac
  shift
done
printf '<runstats><finished exit="success"/></runstats></nmaprun>'
echo "nmap$line" >> "$dir/log"
`

const fakeRouteNaabu = `#!/bin/sh
dir="${0%/*}"
line=''
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-list" ]; then list="$2"; fi
  shift
done
for address in $(cat "$list"); do
  line="$line $address"
  if [ -f "$dir/open/$address" ]; then
    for port in $(cat "$dir/open/$address"); do
      printf '{"ip":"%s","port":%s,"protocol":"tcp"}\n' "$address" "$port"
    done
  fi
done
echo "naabu$line" >> "$dir/log"
`

func newRouteScanner(t *testing.T, answers map[string][]string) *routeScanner {
	t.Helper()
	dir := t.TempDir()
	for name, script := range map[string]string{"nmap": fakeRouteNmap, "naabu": fakeRouteNaabu} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "open"), 0o700); err != nil {
		t.Fatal(err)
	}
	n := NewWithNaabu(filepath.Join(dir, "nmap"), filepath.Join(dir, "naabu"))
	resolver := mappedResolver{answers: map[string][]net.IP{}}
	for name, addresses := range answers {
		for _, address := range addresses {
			resolver.answers[name] = append(resolver.answers[name], net.ParseIP(address))
		}
	}
	n.Resolver = resolver
	return &routeScanner{Nmap: n, t: t, dir: dir}
}

func (s *routeScanner) open(address, ports string) {
	s.t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "open", address), []byte(ports+"\n"), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// invocations returns the scanner runs so far, each with its addresses.
func (s *routeScanner) invocations() []string {
	s.t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.dir, "log"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		s.t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

// withoutRouteTo removes the route to the addresses.
func (s *routeScanner) withoutRouteTo(addresses ...string) {
	s.SetRouteCheck(func(address string) bool { return !slices.Contains(addresses, address) })
}

// losesRouteTo removes the route to an address as soon as the log contains
// the invocation, so that the route is gone when that invocation ends.
func (s *routeScanner) losesRouteTo(address, invocation string) {
	s.SetRouteCheck(func(candidate string) bool {
		return candidate != address || !slices.Contains(s.invocations(), invocation)
	})
}

func routeJob(engine string, targets ...string) config.Job {
	tcp := &config.Protocol{Ports: "22,443", Mode: "connect"}
	if engine == config.EngineNaabuNmap {
		tcp = &config.Protocol{Engine: config.EngineNaabuNmap, Ports: config.NaabuFullPortExpression, Naabu: &config.NaabuOptions{ScanType: "connect"}}
	}
	return config.NormalizeJob(config.Job{Name: "routes", Targets: targets, MaxExpandedHosts: 256, TCP: tcp})
}

func hostByAddress(t *testing.T, snapshot model.Snapshot, address string) model.HostObservation {
	t.Helper()
	for _, host := range snapshot.Hosts {
		if host.Address == address {
			return host
		}
	}
	t.Fatalf("no observation of %s in %#v", address, snapshot.Hosts)
	return model.HostObservation{}
}

func requireNoRoute(t *testing.T, snapshot model.Snapshot, address string) {
	t.Helper()
	host := hostByAddress(t, snapshot, address)
	if host.Status != "unreachable" || host.StatusReason != model.StatusReasonNoRoute {
		t.Fatalf("%s: status %q reason %q, want unreachable without a route", address, host.Status, host.StatusReason)
	}
	if len(host.Protocols) == 0 {
		t.Fatalf("%s: no protocol observation: %#v", address, host)
	}
	for _, protocol := range host.Protocols {
		if protocol.Status != "unreachable" || protocol.StatusReason != model.StatusReasonNoRoute || protocol.DiscoveryState != "" {
			t.Fatalf("%s: protocol %#v, want unreachable without a route", address, protocol)
		}
	}
	for _, state := range snapshot.HostStates {
		if state.Address == address {
			t.Fatalf("%s: host state %q was inferred without a route", address, state.State)
		}
	}
}

func requireRouted(t *testing.T, snapshot model.Snapshot, address string) {
	t.Helper()
	host := hostByAddress(t, snapshot, address)
	if host.StatusReason == model.StatusReasonNoRoute {
		t.Fatalf("%s was recorded without a route: %#v", address, host)
	}
}

// portEvidence returns the addresses that expose each port of a target.
func portEvidence(snapshot model.Snapshot, target string) map[int][]string {
	found := map[int][]string{}
	for _, unit := range snapshot.Units {
		if unit.Target == target {
			for _, port := range unit.Ports {
				found[port.Port] = port.Evidence
			}
		}
	}
	return found
}

func TestHasRouteOnlyDeniesAnAddressWithoutOne(t *testing.T) {
	t.Parallel()
	// 127.255.255.255 is the broadcast address of the loopback network. It
	// stands for the broadcast address of a connected network, which a plain
	// socket may not connect to although the route exists.
	for _, address := range []string{"127.0.0.1", "127.0.0.2", "::ffff:127.0.0.1", "127.255.255.255", "", "edge.example"} {
		if !HasRoute(address) {
			t.Errorf("HasRoute(%q) = false", address)
		}
	}
	for err, want := range map[error]bool{
		syscall.ENETUNREACH:   true,
		syscall.EHOSTUNREACH:  true,
		syscall.EADDRNOTAVAIL: true,
		syscall.EAFNOSUPPORT:  true,
		syscall.EACCES:        false,
		syscall.EINVAL:        false,
		syscall.EMFILE:        false,
		errors.New("other"):   false,
	} {
		wrapped := &net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("connect", err)}
		if got := isNoRouteError(wrapped); got != want {
			t.Errorf("isNoRouteError(%v) = %t, want %t", wrapped, got, want)
		}
	}
}

// Without a route, both engines find nothing and exit successfully, exactly as
// for a host with only filtered ports. The address must not be scanned, and
// its missing coverage must stay visible.
func TestScanLeavesOutAddressWithoutRoute(t *testing.T) {
	t.Parallel()
	for _, engine := range []string{config.EngineNmap, config.EngineNaabuNmap} {
		for _, unrouted := range []string{unroutedV6, routedV4} {
			t.Run(engine+" "+addressFamily(unrouted), func(t *testing.T) {
				t.Parallel()
				routed := routedV4
				if unrouted == routedV4 {
					routed = unroutedV6
				}
				s := newRouteScanner(t, map[string][]string{"edge.example": {routedV4, unroutedV6}})
				s.open(routedV4, "22 443")
				s.open(unroutedV6, "22 443")
				s.withoutRouteTo(unrouted)
				var last Progress
				snapshot, err := s.ScanWithProgress(context.Background(), routeJob(engine, "edge.example"), func(progress Progress) { last = progress })
				if err != nil {
					t.Fatal(err)
				}
				for _, invocation := range s.invocations() {
					if strings.Contains(invocation, unrouted) {
						t.Fatalf("scanner ran for the address without a route: %q", s.invocations())
					}
				}
				requireNoRoute(t, snapshot, unrouted)
				requireRouted(t, snapshot, routed)
				if ports := portEvidence(snapshot, "edge.example"); !reflect.DeepEqual(ports, map[int][]string{22: {routed}, 443: {routed}}) {
					t.Fatalf("ports = %v, want both on %s only", ports, routed)
				}
				if dns := snapshot.DNS["edge.example"]; !slices.Equal(dns, []string{routedV4, unroutedV6}) {
					t.Fatalf("DNS answer = %v, want both addresses", dns)
				}
				if last.TotalProbes == 0 || last.CompletedProbes != last.TotalProbes {
					t.Fatalf("progress ended at %d of %d probes", last.CompletedProbes, last.TotalProbes)
				}
			})
		}
	}
}

func TestScanWithoutAnyRouteStartsNoScanner(t *testing.T) {
	t.Parallel()
	for _, engine := range []string{config.EngineNmap, config.EngineNaabuNmap} {
		t.Run(engine, func(t *testing.T) {
			t.Parallel()
			s := newRouteScanner(t, nil)
			s.withoutRouteTo(routedV4, unroutedV6)
			job := routeJob(engine, routedV4, unroutedV6)
			snapshot, err := s.Scan(context.Background(), job)
			if err != nil {
				t.Fatal(err)
			}
			requireNoRoute(t, snapshot, routedV4)
			requireNoRoute(t, snapshot, unroutedV6)
			if ran := s.invocations(); len(ran) != 0 {
				t.Fatalf("scanner ran without any route: %q", ran)
			}
			canceled, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := s.Scan(canceled, job); err == nil {
				t.Fatal("a canceled scan without any route ended without an error")
			}
		})
	}
}

// A connected network has routes to its network and broadcast addresses, so a
// scan of it stays complete.
func TestScanOfConnectedNetworkKeepsBroadcastAddress(t *testing.T) {
	t.Parallel()
	s := newRouteScanner(t, nil)
	s.SetRouteCheck(HasRoute)
	snapshot, err := s.Scan(context.Background(), routeJob(config.EngineNmap, "127.255.255.252/30"))
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"127.255.255.253", "127.255.255.255"} {
		requireRouted(t, snapshot, address)
	}
	if ran := strings.Join(s.invocations(), " "); !strings.Contains(ran, "127.255.255.255") {
		t.Fatalf("invocations = %q, want the broadcast address", ran)
	}
}

// One invocation can take hours. What it found on an address whose route is
// gone at its end may be only a part, so it is kept as evidence and not
// compared.
func TestScanRecordsRouteLostDuringAnInvocation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, engine, during string
		open                 string
		wantDiscovered       bool
	}{
		{"Nmap", config.EngineNmap, "nmap " + unroutedV6, "22 443", false},
		{"Naabu discovery", config.EngineNaabuNmap, "naabu " + unroutedV6, "22 443", true},
		{"Naabu discovery without ports", config.EngineNaabuNmap, "naabu " + unroutedV6, "", false},
		{"Nmap confirmation", config.EngineNaabuNmap, "nmap " + unroutedV6, "22 443", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			s := newRouteScanner(t, map[string][]string{"edge.example": {routedV4, unroutedV6}})
			s.open(routedV4, "443")
			s.open(unroutedV6, test.open)
			s.losesRouteTo(unroutedV6, test.during)
			snapshot, err := s.Scan(context.Background(), routeJob(test.engine, "edge.example"))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(s.invocations(), test.during) {
				t.Fatalf("invocations = %q, want %q", s.invocations(), test.during)
			}
			requireNoRoute(t, snapshot, unroutedV6)
			requireRouted(t, snapshot, routedV4)
			if ports := portEvidence(snapshot, "edge.example"); !reflect.DeepEqual(ports, map[int][]string{443: {routedV4}}) {
				t.Fatalf("ports = %v, want 443 on %s only", ports, routedV4)
			}
			discovered := 0
			for _, protocol := range hostByAddress(t, snapshot, unroutedV6).Protocols {
				discovered += len(protocol.DiscoveredPorts)
			}
			if test.wantDiscovered != (discovered > 0) {
				t.Fatalf("discovered ports on %s = %d", unroutedV6, discovered)
			}
		})
	}
}

// A resumable cycle scans a host in several work units, days apart when it
// pauses. When only some of them had a route to an address, its ports from the
// other ones are not compared.
func TestMergedCycleLeavesOutAddressThatLostItsRoute(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newRouteScanner(t, map[string][]string{"edge.example": {routedV4, unroutedV6}})
	s.open(routedV4, "22")
	s.open(unroutedV6, "22 443")
	job := routeJob(config.EngineNmap, "edge.example")
	plan, err := s.Plan(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	// Split each family's unit into one per port, as a broad scan is.
	var units []WorkUnit
	for _, unit := range plan.Units {
		for _, port := range []string{"22", "443"} {
			chunk := unit
			chunk.Sequence, chunk.Ports, chunk.PortCount, chunk.Probes = len(units), port, 1, unit.Probes/2
			units = append(units, chunk)
		}
	}
	plan.Units = units
	fragments := make([]model.Snapshot, 0, len(units))
	for index, unit := range units {
		s.withoutRouteTo()
		if index == len(units)-1 {
			s.withoutRouteTo(unroutedV6)
		}
		fragment, err := s.ScanWorkUnit(ctx, job, unit, nil)
		if err != nil {
			t.Fatal(err)
		}
		fragments = append(fragments, fragment)
	}
	for _, reverse := range []bool{false, true} {
		if reverse {
			slices.Reverse(fragments)
		}
		merged := MergeWorkSnapshots(plan, fragments)
		host := hostByAddress(t, merged, unroutedV6)
		if host.StatusReason != model.StatusReasonNoRoute || host.Status != "unreachable" {
			t.Fatalf("reverse=%t: %s = %q %q", reverse, unroutedV6, host.Status, host.StatusReason)
		}
		requireRouted(t, merged, routedV4)
		if ports := portEvidence(merged, "edge.example"); !reflect.DeepEqual(ports, map[int][]string{22: {routedV4}}) {
			t.Fatalf("reverse=%t: ports = %v, want 22 on %s only", reverse, ports, routedV4)
		}
	}
}

func TestNaabuDiscoveryUnitLeavesOutAddressWithoutRoute(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newRouteScanner(t, map[string][]string{"edge.example": {routedV4, unroutedV6}})
	s.open(routedV4, "443")
	s.withoutRouteTo(unroutedV6)
	job := routeJob(config.EngineNaabuNmap, "edge.example")
	plan, err := s.Plan(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	var fragments []model.Snapshot
	for _, unit := range plan.Units {
		fragment, err := s.ScanWorkUnit(ctx, job, unit, nil)
		if err != nil {
			t.Fatal(err)
		}
		fragments = append(fragments, fragment)
	}
	merged := MergeWorkSnapshots(plan, fragments)
	requireNoRoute(t, merged, unroutedV6)
	if got := hostByAddress(t, merged, routedV4).Protocols; len(got) != 1 || len(got[0].DiscoveredPorts) != 1 {
		t.Fatalf("discovery on %s = %#v", routedV4, got)
	}
	if ran := s.invocations(); !slices.Equal(ran, []string{"naabu " + routedV4}) {
		t.Fatalf("invocations = %q", ran)
	}
	for _, unit := range merged.Units {
		if unit.Target != "edge.example" {
			t.Fatalf("unit = %#v", unit)
		}
	}
}

// Addresses of one family share an invocation, so one without a route is
// taken out of it and the others are still scanned.
func TestScanKeepsTheRoutedAddressesOfABatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const unroutedV4 = "198.51.100.7"
	for _, engine := range []string{config.EngineNmap, config.EngineNaabuNmap} {
		t.Run(engine, func(t *testing.T) {
			t.Parallel()
			s := newRouteScanner(t, nil)
			s.open(routedV4, "443")
			s.open(unroutedV4, "443")
			s.withoutRouteTo(unroutedV4)
			job := routeJob(engine, routedV4, unroutedV4)
			direct, err := s.Scan(ctx, job)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := s.Plan(ctx, job)
			if err != nil {
				t.Fatal(err)
			}
			var fragments []model.Snapshot
			for _, unit := range plan.Units {
				fragment, err := s.ScanWorkUnit(ctx, job, unit, nil)
				if err != nil {
					t.Fatal(err)
				}
				fragments = append(fragments, fragment)
			}
			for _, invocation := range s.invocations() {
				if !strings.HasSuffix(invocation, " "+routedV4) || strings.Contains(invocation, unroutedV4) {
					t.Fatalf("invocations = %q", s.invocations())
				}
			}
			for name, snapshot := range map[string]model.Snapshot{"direct": direct, "resumable": MergeWorkSnapshots(plan, fragments)} {
				requireNoRoute(t, snapshot, unroutedV4)
				requireRouted(t, snapshot, routedV4)
				for _, unit := range snapshot.Units {
					if unit.Target == unroutedV4 {
						t.Fatalf("%s: unit of the address without a route = %#v", name, unit)
					}
				}
			}
			if ports := portEvidence(direct, routedV4); !reflect.DeepEqual(ports, map[int][]string{443: {routedV4}}) {
				t.Fatalf("ports = %v", ports)
			}
		})
	}
}

// Any other reason for missing coverage keeps a scan incomplete, so a missing
// route, which can be left out, must never replace it.
func TestNoRouteNeverHidesAnotherIncompleteReason(t *testing.T) {
	t.Parallel()
	const noRoute = model.StatusReasonNoRoute
	for _, test := range []struct {
		status, reason, wantReason string
	}{
		{"unreachable", "nmap-host-timeout", "nmap-host-timeout"},
		{"unreachable", "nmap-omitted", "nmap-omitted"},
		{"unreachable", "incomplete", "incomplete"},
		{"unreachable", "no-route", "no-route"},
		{"unreachable", noRoute, noRoute},
		{"up", "user-set", noRoute},
	} {
		t.Run(fmt.Sprintf("%s %s", test.status, test.reason), func(t *testing.T) {
			t.Parallel()
			for _, order := range [][4]string{
				{"unreachable", noRoute, test.status, test.reason},
				{test.status, test.reason, "unreachable", noRoute},
			} {
				status, reason := mergeHostStatus(order[0], order[1], order[2], order[3])
				if status != "unreachable" || reason != test.wantReason {
					t.Fatalf("merge of %v = %q %q, want unreachable %q", order, status, reason, test.wantReason)
				}
			}
		})
	}
}
