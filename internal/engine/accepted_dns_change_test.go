package engine

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/scanner"
)

// fakeDiscoveryNmap reads what each address shows from a file next to the
// script: "down", or its open TCP ports. With -Pn, Nmap has no answer about a
// host that is down and shows it without open ports.
const fakeDiscoveryNmap = `#!/bin/sh
hosts="${0%/*}/hosts"
alive=no
for arg in "$@"; do
  case "$arg" in
    --version|-V) echo "Nmap version 7.95"; exit 0 ;;
    -Pn) alive=yes ;;
  esac
done
printf '<?xml version="1.0"?><nmaprun>'
for arg in "$@"; do
  case "$arg" in 192.0.2.*) ;; *) continue ;; esac
  read -r ports < "$hosts/$arg"
  if [ "$ports" = down ] && [ "$alive" = no ]; then
    printf '<host><status state="down" reason="no-response"/><address addr="%s" addrtype="ipv4"/></host>' "$arg"
    continue
  fi
  if [ "$ports" = down ]; then ports=''; fi
  printf '<host><status state="up" reason="user-set"/><address addr="%s" addrtype="ipv4"/><ports>' "$arg"
  for port in $ports; do
    printf '<port protocol="tcp" portid="%s"><state state="open"/></port>' "$port"
  done
  printf '</ports></host>'
done
printf '<runstats><finished exit="success"/></runstats></nmaprun>'
`

// scannedName is a stored job of one name that is scanned with
// fakeDiscoveryNmap.
type scannedName struct {
	*routedJob
	nmap   *scanner.Nmap
	hosts  string
	answer []net.IP
}

func (n *scannedName) LookupIP(context.Context, string, string) ([]net.IP, error) {
	return n.answer, nil
}

func newScannedName(t *testing.T, assumeAlive bool) *scannedName {
	t.Helper()
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	job.AssumeAlive = &assumeAlive
	return newScannedJob(t, job)
}

func newScannedJob(t *testing.T, job config.Job) *scannedName {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nmap"), []byte(fakeDiscoveryNmap), 0o700); err != nil {
		t.Fatal(err)
	}
	name := &scannedName{nmap: scanner.New(filepath.Join(dir, "nmap")), hosts: filepath.Join(dir, "hosts")}
	if err := os.Mkdir(name.hosts, 0o700); err != nil {
		t.Fatal(err)
	}
	name.nmap.Resolver = name
	name.routedJob = newStoredJob(t, newRoutedStore(t), job)
	return name
}

// scan has pairs of an address in the DNS answer and what it shows.
func (n *scannedName) scan(shows ...string) []model.Event {
	n.t.Helper()
	n.answer = nil
	for index := 0; index < len(shows); index += 2 {
		n.answer = append(n.answer, net.ParseIP(shows[index]))
		if err := os.WriteFile(filepath.Join(n.hosts, shows[index]), []byte(shows[index+1]+"\n"), 0o600); err != nil {
			n.t.Fatal(err)
		}
	}
	snapshot, err := n.nmap.Scan(n.t.Context(), n.record.Job)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.routedJob.scan(snapshot)
}

// expect scans and requires exactly the given events, each as its type without
// the prefix, followed by the keys of its changes.
func (n *scannedName) expect(step string, want []string, shows ...string) {
	n.t.Helper()
	var got []string
	for _, event := range n.scan(shows...) {
		got = append(got, strings.TrimSpace(strings.TrimPrefix(event.Type, "changes-")+" "+strings.Join(sorted(changeKeys(event.Changes)), " ")))
	}
	if !slices.Equal(got, want) {
		n.t.Fatalf("%s: events %q, want %q", step, got, want)
	}
}

func (n *scannedName) acceptAll() {
	n.t.Helper()
	for key := range n.state().Incidents {
		n.accept(key)
	}
}

// After an accepted DNS change, an outage of an address is one change of its
// host, as for an address that was in the baseline from the start.
func TestOutageAfterAnAcceptedDNSChangeIsOneHostChange(t *testing.T) {
	t.Parallel()
	const (
		first, second = "192.0.2.10", "192.0.2.11"
		dnsFirst      = "dns|edge.example|" + first
		dnsSecond     = "dns|edge.example|" + second
		ports         = "22 443"
	)
	onSecond := strings.Join(sorted([]string{portAddressChangeKey(22, second), portAddressChangeKey(443, second)}), " ")
	for _, acceptPorts := range []bool{true, false} {
		name := map[bool]string{true: "its ports are accepted", false: "its ports are not accepted"}[acceptPorts]
		t.Run("an added address, "+name, func(t *testing.T) {
			t.Parallel()
			job := newScannedName(t, false)
			job.scan(first, ports)
			job.expect("the address joins", []string{"detected " + dnsSecond}, first, ports, second, ports)
			job.accept(dnsSecond)
			job.expect("its ports are reported", []string{"detected " + onSecond}, first, ports, second, ports)
			if acceptPorts {
				job.acceptAll()
				job.expect("nothing changes", nil, first, ports, second, ports)
			}
			job.expect("it goes down", []string{"detected host|" + second}, first, ports, second, "down")
			for range 3 {
				job.expect("it stays down", nil, first, ports, second, "down")
			}
			if acceptPorts {
				job.expect("it is back", []string{"recovered host|" + second}, first, ports, second, ports)
			}
		})
		t.Run("a moved name, "+name, func(t *testing.T) {
			t.Parallel()
			job := newScannedName(t, false)
			job.scan(first, ports)
			job.expect("the name moves", []string{"detected " + dnsFirst + " " + dnsSecond}, second, ports)
			job.acceptAll()
			job.expect("its ports are reported", []string{"detected " + onSecond}, second, ports)
			if acceptPorts {
				job.acceptAll()
				job.expect("nothing changes", nil, second, ports)
			}
			job.expect("it goes down", []string{"detected host|" + second}, second, "down")
			for range 3 {
				job.expect("it stays down", nil, second, "down")
			}
			if acceptPorts {
				job.expect("it is back", []string{"recovered host|" + second}, second, ports)
			}
		})
	}
	t.Run("a removed address", func(t *testing.T) {
		t.Parallel()
		job := newScannedName(t, false)
		job.scan(first, ports, second, ports)
		job.expect("the address leaves", []string{"detected " + dnsSecond}, first, ports)
		job.accept(dnsSecond)
		job.expect("nothing changes", nil, first, ports)
		job.expect("the other one goes down", []string{"detected host|" + first}, first, "down")
		for range 3 {
			job.expect("it stays down", nil, first, "down")
		}
		job.expect("it is back", []string{"recovered host|" + first}, first, ports)
	})
	t.Run("a sibling closes a port", func(t *testing.T) {
		t.Parallel()
		job := newScannedName(t, false)
		job.scan(first, ports, second, ports)
		job.expect("the address leaves", []string{"detected " + dnsSecond}, first, ports)
		job.accept(dnsSecond)
		// The host is up, so this is no outage.
		job.expect("the port closes", []string{"detected " + portKey(443)}, first, "22")
	})
	t.Run("an address that is down when it joins", func(t *testing.T) {
		t.Parallel()
		job := newScannedName(t, false)
		job.scan(first, ports)
		job.expect("the address joins", []string{"detected " + dnsSecond}, first, ports, second, "down")
		job.accept(dnsSecond)
		for range 2 {
			job.expect("it was never seen up", nil, first, ports, second, "down")
		}
		job.expect("it comes up", []string{"detected " + onSecond}, first, ports, second, ports)
		job.expect("it goes down", []string{"detected host|" + second}, first, ports, second, "down")
	})
	t.Run("an accepted outage", func(t *testing.T) {
		t.Parallel()
		job := newScannedName(t, false)
		job.scan(first, ports)
		job.expect("the name moves", []string{"detected " + dnsFirst + " " + dnsSecond}, second, ports)
		job.acceptAll()
		job.scan(second, ports)
		job.acceptAll()
		job.expect("it goes down", []string{"detected host|" + second}, second, "down")
		job.accept("host|" + second)
		if units := job.state().Baseline.Units; len(units) != 1 || len(units[0].Ports) != 0 {
			t.Fatalf("a baseline without any live address expects %#v", units)
		}
		job.expect("nothing changes", nil, second, "down")
		job.expect("it is back with its ports", []string{"detected host|" + second + " " + strings.Join(sorted([]string{portKey(22), portKey(443)}), " ")}, second, ports)
	})
}

// A job that assumes that its targets are alive has no host states. It reports
// the closed ports, before and after a DNS change.
func TestOutageOfAnAssumedLiveTargetIsReportedAsClosedPorts(t *testing.T) {
	t.Parallel()
	const first, second, ports = "192.0.2.10", "192.0.2.11", "22 443"
	on := func(address string) string {
		return strings.Join(sorted([]string{portAddressChangeKey(22, address), portAddressChangeKey(443, address)}), " ")
	}
	closed := strings.Join(sorted([]string{portKey(22), portKey(443)}), " ")
	noStates := func(t *testing.T, job *scannedName) {
		t.Helper()
		if states := job.state().Baseline.HostStates; len(states) != 0 {
			t.Fatalf("the baseline has the host states %#v", states)
		}
	}
	t.Run("an added address", func(t *testing.T) {
		t.Parallel()
		job := newScannedName(t, true)
		job.scan(first, ports)
		job.scan(first, ports, second, ports)
		job.acceptAll()
		job.expect("its ports are reported", []string{"detected " + on(second)}, first, ports, second, ports)
		job.acceptAll()
		job.expect("nothing changes", nil, first, ports, second, ports)
		job.expect("it goes down", []string{"detected " + on(second)}, first, ports, second, "down")
		noStates(t, job)
	})
	t.Run("a removed address", func(t *testing.T) {
		t.Parallel()
		job := newScannedName(t, true)
		job.scan(first, ports, second, ports)
		job.scan(first, ports)
		job.acceptAll()
		job.expect("nothing changes", nil, first, ports)
		job.expect("the other one goes down", []string{"scan-anomaly"}, first, "down")
		job.expect("it stays down", []string{"detected " + closed}, first, "down")
		noStates(t, job)
	})
}

// The port of a name can be accepted on an address that is not in the baseline's
// DNS answer. While scans reach that address, its port counts, whatever happens
// to the other addresses.
func TestAcceptedPortOfAnAddressOutsideTheBaselineAnswer(t *testing.T) {
	t.Parallel()
	const first, second = "192.0.2.10", "192.0.2.11"
	const joined = "dns|edge.example|" + second
	alive := false
	settings := func(mode string) config.Job {
		job := dualStackJob(mode)
		job.AssumeAlive = &alive
		if mode == config.DNSComparisonAggregate {
			// Such a job has host states only for addresses that it lists.
			job.Targets = append(job.Targets, first)
		}
		return config.NormalizeJob(job)
	}
	for _, test := range []struct {
		name string
		// accepted returns a job whose baseline has port 443 on both addresses,
		// and the first address only in its DNS answer.
		accepted func(t *testing.T) *scannedName
	}{
		{"an address that joined", func(t *testing.T) *scannedName {
			job := newScannedJob(t, settings(config.DNSComparisonAddressSensitive))
			job.scan(first, "22")
			job.expect("the address joins", []string{"detected " + joined + " " + portKey(443)}, first, "22 443", second, "443")
			job.accept(portKey(443))
			return job
		}},
		{"a removed address that came back", func(t *testing.T) *scannedName {
			job := newScannedJob(t, settings(config.DNSComparisonAddressSensitive))
			job.scan(first, "22 443", second, "443")
			job.expect("the address leaves", []string{"detected " + joined}, first, "22 443")
			job.accept(joined)
			job.expect("the address is back", []string{"detected " + joined}, first, "22 443", second, "443")
			return job
		}},
		{"a job that does not compare DNS answers", func(t *testing.T) *scannedName {
			job := newScannedJob(t, settings(config.DNSComparisonAggregate))
			job.scan(first, "22")
			job.scan(first, "22 443", second, "443")
			job.acceptAll()
			return job
		}},
	} {
		t.Run(test.name+" keeps it when the other one is accepted as down", func(t *testing.T) {
			t.Parallel()
			job := test.accepted(t)
			job.expect("the first address goes down", []string{"detected host|" + first}, first, "down", second, "443")
			job.accept("host|" + first)
			if got := job.baselineAddresses(443); !slices.Equal(got, []string{second}) {
				t.Fatalf("the baseline has the port on %q", got)
			}
			job.expect("nothing changes", nil, first, "down", second, "443")
		})
		t.Run(test.name+" closes it while the other one is down", func(t *testing.T) {
			t.Parallel()
			job := test.accepted(t)
			job.expect("it closes", []string{"detected host|" + first + " " + portKey(443)}, first, "down", second, "22")
		})
	}
}

// Accepting that a host is down keeps every port that another address of the
// name still exposes, also when no finding told that it does.
func TestAcceptedOutageKeepsPortsThatTheLastScansSaw(t *testing.T) {
	t.Parallel()
	const first, second, third = "192.0.2.10", "192.0.2.11", "192.0.2.12"
	const host, dnsSecond, dnsThird = "host|" + first, "dns|edge.example|" + second, "dns|edge.example|" + third
	aggregate := func(t *testing.T) *routedJob {
		alive := false
		settings := dualStackJob(config.DNSComparisonAggregate)
		// Such a job has host states only for addresses that it lists.
		settings.AssumeAlive, settings.Targets = &alive, []string{dualStackTarget, first}
		job := newStoredJob(t, newRoutedStore(t), config.NormalizeJob(settings))
		job.scan(listed(t, nameSnapshot([]string{first, second}, exposure{22: {first, second}}), first))
		opened := listed(t, nameSnapshot([]string{first, second}, exposure{22: {first, second}, 443: {first}}), first)
		job.expect("a port opens on the first address", opened, []string{portKey(443), "port|" + first + "|tcp|443"}, nil)
		job.accept(portKey(443))
		job.accept("port|" + first + "|tcp|443")
		job.expect("it opens on the second one too", listed(t, nameSnapshot([]string{first, second}, exposure{22: {first, second}, 443: {first, second}}), first), nil, nil)
		return job
	}
	down := func(t *testing.T) model.Snapshot {
		return withHostDown(listed(t, nameSnapshot([]string{first, second}, exposure{22: {second}, 443: {second}}), first), first)
	}
	t.Run("a job that does not report the addresses of a port", func(t *testing.T) {
		t.Parallel()
		job := aggregate(t)
		job.expect("the first address goes down", down(t), []string{host}, nil)
		job.accept(host)
		if got := job.baselineAddresses(443); !slices.Equal(got, []string{second}) {
			t.Fatalf("the baseline has the port on %q", got)
		}
		job.expect("nothing changes", down(t), nil, nil)
	})
	t.Run("such a job whose last scan could not see the other address", func(t *testing.T) {
		t.Parallel()
		job := aggregate(t)
		job.expect("the first address goes down", withHostTimeout(withHostDown(listed(t, nameSnapshot([]string{first, second}, nil), first), first), second), []string{host}, nil)
		job.accept(host)
		job.expect("nothing changes", down(t), nil, nil)
	})
	t.Run("an address that came back in an incomplete scan", func(t *testing.T) {
		t.Parallel()
		job := newDiscoveredJob(t, dualStackTarget)
		job.scan(nameSnapshot([]string{first, second}, exposure{443: {first, second}}))
		job.expect("an address leaves", nameSnapshot([]string{first}, exposure{443: {first}}), []string{dnsSecond}, nil)
		job.accept(dnsSecond)
		all := []string{first, second, third}
		// The scan does not cover the third address, so it does not report which
		// addresses joined.
		job.expect("it is back, and the other one is down", withHostTimeout(withHostDown(nameSnapshot(all, exposure{443: {second}}), first), third), []string{host}, nil)
		job.accept(host)
		job.expect("the scan is complete", withHostDown(nameSnapshot(all, exposure{443: {second}}), first), []string{dnsSecond, dnsThird}, nil)
	})
}

// listed adds an address of the name as a target of its own.
func listed(t *testing.T, snapshot model.Snapshot, address string) model.Snapshot {
	t.Helper()
	target := renamed(t, snapshot, dualStackTarget, address)
	target.DNS = nil
	for index := range target.Units {
		target.Units[index].Addresses = []string{address}
		for port := range target.Units[index].Ports {
			state := &target.Units[index].Ports[port]
			state.Evidence = slices.DeleteFunc(state.Evidence, func(on string) bool { return on != address })
		}
		target.Units[index].Ports = slices.DeleteFunc(target.Units[index].Ports, func(port model.PortState) bool { return len(port.Evidence) == 0 })
	}
	return joined(snapshot, target)
}

func TestExposedOnlyWhereFollowsTheDNSAnswer(t *testing.T) {
	t.Parallel()
	const live, down, left = "192.0.2.10", "192.0.2.11", "192.0.2.12"
	for _, test := range []struct {
		name string
		// answer is the baseline's DNS answer, and now the one of the scan.
		answer, now, addresses []string
		matches                []string
		want                   bool
	}{
		{"a target without a DNS answer", nil, nil, []string{down}, []string{down}, true},
		{"a port without known addresses", []string{down}, []string{down}, nil, []string{down}, false},
		{"one address of two", []string{live, down}, []string{live, down}, []string{live, down}, []string{down}, false},
		{"an address that left the answer", []string{down}, []string{down}, []string{down, left}, []string{down}, true},
		{"an address that left the answer without a decision", []string{live, down}, []string{down}, []string{live, down}, []string{down}, false},
		{"an address that joined the answer", []string{down}, []string{down, live}, []string{down, live}, []string{down}, false},
		{"a name that moved", []string{down}, []string{down}, []string{left}, []string{down}, true},
		{"a name that moved to two addresses", []string{live, down}, []string{live, down}, []string{left}, []string{down}, false},
		// The baseline does not have the current answer of a name whose
		// answers rotate. The port was accepted on the address that is down.
		{"an address that never joined the answer", []string{live}, []string{down}, []string{down}, []string{down}, true},
	} {
		baseline := model.Snapshot{DNS: map[string][]string{dualStackTarget: test.answer}}
		current := model.Snapshot{DNS: map[string][]string{dualStackTarget: test.now}}
		if got := exposedOnlyWhere(baseline, current, dualStackTarget, test.addresses, func(address string) bool { return slices.Contains(test.matches, address) }); got != test.want {
			t.Errorf("%s: %t, want %t", test.name, got, test.want)
		}
	}
}
