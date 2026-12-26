package engine

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/scanner"
)

const (
	udpPort = "port|edge.example|udp|161"
	udpOnV4 = "port-address|edge.example|udp|161|" + dualStackV4
	udpOnV6 = "port-address|edge.example|udp|161|" + dualStackV6
)

// newUDPJob is a stored job whose baseline has a name that shows the given
// states on UDP port 161.
func newUDPJob(t *testing.T, v4, v6 string) *routedJob {
	t.Helper()
	job := newRoutedJob(t)
	job.scan(udpShown(v4, v6))
	return job
}

func udpShown(v4, v6 string) model.Snapshot {
	return withListedAddress(shownSnapshot("udp", shown{dualStackV4: v4, dualStackV6: v6}))
}

// changeValues lists the changes of the events of one type with their values.
func changeValues(events []model.Event, eventType string) []string {
	var values []string
	for _, event := range events {
		if event.Type != eventType {
			continue
		}
		for _, change := range event.Changes {
			values = append(values, fmt.Sprintf("%s: %s -> %s (%s)", change.Key, change.Old, change.New, change.Severity))
		}
	}
	slices.Sort(values)
	return values
}

// A silent UDP port and one that answers are different states of an address,
// also when another address of the name already answers.
func TestUDPStateIsComparedOnEachAddress(t *testing.T) {
	t.Parallel()
	type step struct {
		v4, v6    string
		detected  []string
		recovered []string
		accept    []string
	}
	for _, test := range []struct {
		name   string
		v4, v6 string
		steps  []step
	}{
		{
			name: "a silent address starts to answer", v4: "open", v6: "open|filtered",
			steps: []step{
				{v4: "open", v6: "open|filtered"},
				{v4: "open", v6: "open", detected: []string{udpOnV6 + ": open|filtered -> open (critical)"}},
				{v4: "open", v6: "open", accept: []string{udpOnV6}},
				{v4: "open", v6: "open"},
				{v4: "open", v6: "closed", detected: []string{udpOnV6 + ": open -> not-open (info)"}},
			},
		},
		{
			name: "a silent address answers for a while", v4: "open", v6: "open|filtered",
			steps: []step{
				{v4: "open", v6: "open", detected: []string{udpOnV6 + ": open|filtered -> open (critical)"}},
				{v4: "open", v6: "open|filtered", recovered: []string{udpOnV6 + ": open -> open|filtered (critical)"}},
				{v4: "open", v6: "open|filtered"},
			},
		},
		{
			name: "a port appears on a silent address", v4: "open", v6: "closed",
			steps: []step{
				{v4: "open", v6: "open|filtered", detected: []string{udpOnV6 + ": not-open -> open|filtered (warning)"}, accept: []string{udpOnV6}},
				{v4: "open", v6: "open|filtered"},
				{v4: "open", v6: "open", detected: []string{udpOnV6 + ": open|filtered -> open (critical)"}, accept: []string{udpOnV6}},
				{v4: "open", v6: "open"},
			},
		},
		{
			name: "a port appears silently and then answers", v4: "open", v6: "closed",
			steps: []step{
				{v4: "open", v6: "open|filtered", detected: []string{udpOnV6 + ": not-open -> open|filtered (warning)"}},
				{v4: "open", v6: "open", detected: []string{udpOnV6 + ": not-open -> open (critical)"}},
				// It stays exposed, so a lost answer is no new alert.
				{v4: "open", v6: "open|filtered"},
				{v4: "open", v6: "open", accept: []string{udpOnV6}},
				{v4: "open", v6: "open"},
			},
		},
		{
			name: "the addresses of a silent name answer one after the other", v4: "open|filtered", v6: "open|filtered",
			steps: []step{
				{v4: "open", v6: "open|filtered", detected: []string{udpPort + ": open|filtered -> open (critical)"}, accept: []string{udpPort}},
				{v4: "open", v6: "open|filtered"},
				{v4: "open", v6: "open", detected: []string{udpOnV6 + ": open|filtered -> open (critical)"}, accept: []string{udpOnV6}},
				{v4: "open", v6: "open"},
			},
		},
		{
			name: "a silent name answers on both addresses", v4: "open|filtered", v6: "open|filtered",
			steps: []step{
				{v4: "open", v6: "open", detected: []string{udpPort + ": open|filtered -> open (critical)"}, accept: []string{udpPort}},
				{v4: "open", v6: "open"},
			},
		},
		{
			name: "a port opens on both addresses and answers on one", v4: "closed", v6: "closed",
			steps: []step{
				{v4: "open", v6: "open|filtered", detected: []string{udpPort + ": not-open -> open (critical)"}, accept: []string{udpPort}},
				{v4: "open", v6: "open|filtered"},
				{v4: "open", v6: "open", detected: []string{udpOnV6 + ": open|filtered -> open (critical)"}},
			},
		},
		{
			name: "one address closes while the other starts to answer", v4: "open|filtered", v6: "open|filtered",
			steps: []step{
				{
					v4: "closed", v6: "open",
					detected: []string{udpOnV4 + ": open|filtered -> not-open (info)", udpPort + ": open|filtered -> open (critical)"},
					accept:   []string{udpPort},
				},
				{v4: "open|filtered", v6: "open", recovered: []string{udpOnV4 + ": not-open -> open|filtered (info)"}},
				{v4: "open", v6: "open", detected: []string{udpOnV4 + ": open|filtered -> open (critical)"}},
			},
		},
		{
			name: "the other address answers", v4: "open", v6: "open|filtered",
			steps: []step{
				{v4: "open|filtered", v6: "open", detected: []string{udpOnV6 + ": open|filtered -> open (critical)"}, accept: []string{udpOnV6}},
				{v4: "open|filtered", v6: "open"},
				{v4: "open", v6: "open|filtered"},
			},
		},
		{
			name: "one address closes and the other stays silent", v4: "open", v6: "open|filtered",
			steps: []step{
				{
					v4: "closed", v6: "open|filtered",
					detected: []string{udpOnV4 + ": open -> not-open (info)", udpPort + ": open -> open|filtered (warning)"},
					accept:   []string{udpOnV4},
				},
				{v4: "closed", v6: "open|filtered", accept: []string{udpPort}},
				{v4: "closed", v6: "open|filtered"},
				{v4: "closed", v6: "open", detected: []string{udpPort + ": open|filtered -> open (critical)"}},
			},
		},
		{
			name: "the silent address closes", v4: "open", v6: "open|filtered",
			steps: []step{
				{v4: "open", v6: "closed", detected: []string{udpOnV6 + ": open|filtered -> not-open (info)"}, accept: []string{udpOnV6}},
				{v4: "open", v6: "closed"},
				{v4: "open", v6: "open", detected: []string{udpOnV6 + ": not-open -> open (critical)"}},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			job := newUDPJob(t, test.v4, test.v6)
			for index, step := range test.steps {
				events := job.scan(udpShown(step.v4, step.v6))
				if got := changeValues(events, "changes-detected"); !slices.Equal(got, step.detected) {
					t.Fatalf("step %d: detected %q, want %q", index+1, got, step.detected)
				}
				if got := changeValues(events, "changes-recovered"); !slices.Equal(got, step.recovered) {
					t.Fatalf("step %d: recovered %q, want %q", index+1, got, step.recovered)
				}
				for _, key := range step.accept {
					job.accept(key)
				}
			}
		})
	}
}

// renamed replaces names and addresses in a snapshot, given as pairs of an old
// and a new value.
func renamed(t *testing.T, snapshot model.Snapshot, pairs ...string) model.Snapshot {
	t.Helper()
	payload, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var result model.Snapshot
	if err := json.Unmarshal([]byte(strings.NewReplacer(pairs...).Replace(string(payload))), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

// joined is one scan of the names of several snapshots. The first snapshot
// that has an address gives its host.
func joined(snapshots ...model.Snapshot) model.Snapshot {
	result := model.Snapshot{DNS: map[string][]string{}}
	hosts := map[string]bool{}
	for _, snapshot := range snapshots {
		result.Scopes = append(result.Scopes, snapshot.Scopes...)
		result.Units = append(result.Units, snapshot.Units...)
		maps.Copy(result.DNS, snapshot.DNS)
		for _, host := range snapshot.Hosts {
			if !hosts[host.Address] {
				hosts[host.Address] = true
				result.Hosts = append(result.Hosts, host)
			}
		}
	}
	result.Normalize()
	return result
}

// Whatever a name showed and shows now, accepting every incident ends the
// alerts, and the baseline then has the state of each address: the port is
// reported again as soon as a silent address answers.
func TestAcceptedUDPStatesAreQuietAndComplete(t *testing.T) {
	t.Parallel()
	db := newRoutedStore(t)
	seen := map[string]bool{}
	states := []string{"closed", "open|filtered", "open"}
	everyShown(states, bothAddresses, func(expected shown) {
		everyShown(states, bothAddresses, func(now shown) {
			// The same change with the addresses the other way around is the same
			// case.
			on := func(address string) string { return expected[address] + " to " + now[address] }
			name := on(dualStackV4) + ", " + on(dualStackV6)
			if maps.Equal(expected, now) || seen[on(dualStackV6)+", "+on(dualStackV4)] {
				return
			}
			seen[name] = true
			job := newRoutedJobIn(t, db, name)
			job.scan(udpShown(expected[dualStackV4], expected[dualStackV6]))
			settled := udpShown(now[dualStackV4], now[dualStackV6])
			job.scan(settled)
			for _, key := range slices.Sorted(maps.Keys(job.state().Incidents)) {
				job.accept(key)
			}
			if events := job.scan(settled); len(events) != 0 || len(job.state().Incidents) != 0 {
				t.Errorf("%s: events %#v and incidents %#v after every incident was accepted", name, events, job.state().Incidents)
			}
			for _, address := range bothAddresses {
				// An answer that got lost while another address answers gave no
				// change, so the baseline still has it.
				if now[address] != "open|filtered" || expected[address] == "open" && (now[dualStackV4] == "open" || now[dualStackV6] == "open") {
					continue
				}
				answers := maps.Clone(now)
				answers[address] = "open"
				if got := detectedChangeKeys(job.scan(udpShown(answers[dualStackV4], answers[dualStackV6]))); len(got) != 1 {
					t.Errorf("%s: detected %q when the port answers on %s", name, got, address)
				}
				job.scan(settled)
			}
		})
	})
}

// Before the state of each address was compared, an incident for one address
// had the state of the whole name.
func TestIncidentWithTheStateOfTheNameGoesOn(t *testing.T) {
	t.Parallel()
	older := func(t *testing.T) (*routedJob, model.Incident) {
		job := newUDPJob(t, "open", "closed")
		job.expect("the port appears on IPv6", udpShown("open", "open"), []string{udpOnV6}, nil)
		incident := job.state().Incidents[udpOnV6]
		if incident.Change.New != "open" || incident.AddressStates != nil {
			t.Fatalf("incident %#v", incident)
		}
		return job, incident
	}
	t.Run("it is accepted with the state of its address", func(t *testing.T) {
		t.Parallel()
		job, incident := older(t)
		for range 2 {
			job.expect("the port is silent on IPv6", udpShown("open", "open|filtered"), nil, nil)
			got := job.state().Incidents[udpOnV6]
			if got.Change != incident.Change || got.ScanID != incident.ScanID || !got.OpenedAt.Equal(incident.OpenedAt) {
				t.Fatalf("incident %#v, want %#v", got, incident)
			}
			if !maps.Equal(got.AddressStates, map[string]string{dualStackV6: "open|filtered"}) {
				t.Fatalf("states %v", got.AddressStates)
			}
		}
		job.accept(udpOnV6)
		job.expect("nothing changes", udpShown("open", "open|filtered"), nil, nil)
		job.expect("IPv6 answers", udpShown("open", "open"), []string{udpOnV6}, nil)
	})
	t.Run("it recovers when the port closes", func(t *testing.T) {
		t.Parallel()
		job, _ := older(t)
		job.expect("the port is silent on IPv6", udpShown("open", "open|filtered"), nil, nil)
		job.expect("the port closes on IPv6", udpShown("open", "closed"), nil, []string{udpOnV6})
	})
	t.Run("it is suppressed", func(t *testing.T) {
		t.Parallel()
		job, _ := older(t)
		job.expect("the port is silent on IPv6", udpShown("open", "open|filtered"), nil, nil)
		job.suppress(udpOnV6)
		job.expect("it is suppressed", udpShown("open", "open|filtered"), nil, nil)
		if got := job.state().SuppressedAddressStates[udpOnV6]; !maps.Equal(got, map[string]string{dualStackV6: "open|filtered"}) {
			t.Fatalf("states %v", got)
		}
		job.expect("the suppression ends", udpShown("open", "open|filtered"), []string{udpOnV6}, nil)
		if state := job.state(); len(state.SuppressedAddressStates) != 0 || state.Incidents[udpOnV6].AddressStates[dualStackV6] != "open|filtered" {
			t.Fatalf("incident %#v, suppressed %v", state.Incidents[udpOnV6], state.SuppressedAddressStates)
		}
	})
}

// A UDP port that answers in only some scans is confirmed as exposed after as
// many scans as the job needs, in the state that each of them saw at least. The
// answer is reported when as many scans in a row saw it.
func TestUnsteadyUDPAnswerConfirmsTheExposure(t *testing.T) {
	t.Parallel()
	const silent, answers = "open|filtered", "open"
	exposed, answered := udpOnV6+": not-open -> open|filtered (warning)", udpOnV6+": not-open -> open (critical)"
	for _, test := range []struct {
		name          string
		confirmations int
		v6            []string
		// want has the change that each scan reports, by the number of the scan.
		want map[int]string
	}{
		{"an answer in every other scan", 2, []string{answers, silent, answers, silent, answers, answers, silent}, map[int]string{2: exposed, 6: answered}},
		{"an answer in every other scan of three", 3, []string{answers, silent, answers, silent, answers, silent, answers}, map[int]string{3: exposed}},
		{"answers in a row after unsteady ones", 4, []string{silent, answers, silent, answers, answers, answers, answers}, map[int]string{4: exposed, 7: answered}},
		{"silence before the answers", 2, []string{silent, answers, answers}, map[int]string{2: exposed, 3: answered}},
		{"silence before the answers of three", 3, []string{silent, answers, answers, answers, answers}, map[int]string{3: exposed, 4: answered}},
		{"only answers", 3, []string{answers, answers, answers, answers}, map[int]string{3: answered}},
		{"only silence", 3, []string{silent, silent, silent, silent}, map[int]string{3: exposed}},
		{"a closed port starts over", 3, []string{answers, silent, "closed", answers, silent, answers}, map[int]string{6: exposed}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			job := dualStackJob(config.DNSComparisonAddressSensitive)
			job.Change.Confirmations = test.confirmations
			state := dualStackState(udpShown("open", "closed"), job)
			for index, v6 := range test.v6 {
				_, events, _ := finish(t, &state, job, fmt.Sprintf("scan-%d", index+1), udpShown("open", v6))
				if got := strings.Join(changeValues(events, "changes-detected"), " "); got != test.want[index+1] || len(recoveredChangeKeys(events)) != 0 {
					t.Fatalf("scan %d: events %#v, want %q", index+1, events, test.want[index+1])
				}
			}
		})
	}
}

// An incident that reports an exposed port is accepted as that, also when the
// last scan saw the port answer. The answer is a change of its own.
func TestAcceptedExposureIsNoAcceptedAnswer(t *testing.T) {
	t.Parallel()
	settings := dualStackJob(config.DNSComparisonAddressSensitive)
	settings.Change.Confirmations = 2
	job := newStoredJob(t, newRoutedStore(t), settings)
	job.scan(udpShown("open", "closed"))
	job.expect("the port appears on IPv6", udpShown("open", "open|filtered"), nil, nil)
	job.expect("it answers", udpShown("open", "open"), []string{udpOnV6}, nil)
	if incident := job.state().Incidents[udpOnV6]; incident.Change.New != "open|filtered" || len(incident.AddressStates) != 0 {
		t.Fatalf("incident %#v", incident)
	}
	job.accept(udpOnV6)
	job.expect("it answers after the decision", udpShown("open", "open"), nil, nil)
	if got := changeValues(job.scan(udpShown("open", "open")), "changes-detected"); !slices.Equal(got, []string{udpOnV6 + ": open|filtered -> open (critical)"}) {
		t.Fatalf("detected %q", got)
	}
}

// A baseline of an older version can lack the hosts, or their detailed rows.
// The state on an address is then not known, and a name that has not changed
// gives no change.
func TestBaselineWithoutHostRowsUsesTheStateOfTheName(t *testing.T) {
	t.Parallel()
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	for name, strip := range map[string]func(*model.Snapshot){
		"no hosts": func(snapshot *model.Snapshot) { snapshot.Hosts = nil },
		"no rows": func(snapshot *model.Snapshot) {
			for host := range snapshot.Hosts {
				for protocol := range snapshot.Hosts[host].Protocols {
					snapshot.Hosts[host].Protocols[protocol].Ports = nil
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			baseline := udpShown("open", "open|filtered")
			strip(&baseline)
			for _, v6 := range []string{"open|filtered", "open"} {
				state := dualStackState(baseline, job)
				if _, events, _ := finish(t, &state, job, "scan", udpShown("open", v6)); len(events) != 0 || len(state.Incidents) != 0 {
					t.Fatalf("IPv6 %s: events %#v", v6, events)
				}
			}
			state := dualStackState(baseline, job)
			_, events, _ := finish(t, &state, job, "scan", udpShown("open", "closed"))
			if got := changeValues(events, "changes-detected"); !slices.Equal(got, []string{udpOnV6 + ": open -> not-open (info)"}) {
				t.Fatalf("detected %q", got)
			}
		})
	}
}

// A port whose addresses the baseline does not know gets them from a scan, with
// the state on each.
func TestLearnedAddressesHaveTheirState(t *testing.T) {
	t.Parallel()
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	baseline := udpShown("open", "open|filtered")
	baseline.Hosts = nil
	for unit := range baseline.Units {
		if baseline.Units[unit].Target == dualStackTarget {
			baseline.Units[unit].Ports[0].Evidence = nil
		}
	}
	state := dualStackState(baseline, job)
	if _, events, _ := finish(t, &state, job, "learn", udpShown("open", "open|filtered")); len(events) != 0 {
		t.Fatalf("events %#v", events)
	}
	_, events, _ := finish(t, &state, job, "answer", udpShown("open", "open"))
	if got := changeValues(events, "changes-detected"); !slices.Equal(got, []string{udpOnV6 + ": open|filtered -> open (critical)"}) {
		t.Fatalf("detected %q", got)
	}
}

// A baseline sample that hears an answer on another address does not agree with
// the samples before it.
func TestBaselineSamplesAgreeOnTheStateOfEachAddress(t *testing.T) {
	t.Parallel()
	hash := func(v4, v6 string) string {
		return snapshotHashForDNSMode(udpShown(v4, v6), config.DNSComparisonAddressSensitive)
	}
	silent, answers := hash("open", "open|filtered"), hash("open", "open")
	if silent == answers || silent == hash("open|filtered", "open") {
		t.Fatal("samples with other states on the addresses agree")
	}
	if silent != hash("open", "open|filtered") {
		t.Fatal("equal samples do not agree")
	}
	if snapshotHashForDNSMode(udpShown("open", "open|filtered"), config.DNSComparisonAggregate) != snapshotHashForDNSMode(udpShown("open", "open"), config.DNSComparisonAggregate) {
		t.Fatal("an aggregate job compares the state of each address")
	}
}

// Names can share an address. What an administrator accepts for one name does
// not change what the baseline expects of the other.
func TestAcceptedStateOfASharedAddressStaysWithItsName(t *testing.T) {
	t.Parallel()
	const other = "www.example"
	// The port is in the given state on IPv6, and on the address of its own that
	// each name has.
	names := func(edge, www, v6 string) model.Snapshot {
		second := renamed(t, shownSnapshot("udp", shown{dualStackV4: www, dualStackV6: v6}), dualStackTarget, other, dualStackV4, dualStackSecondV4)
		return joined(udpShown(edge, v6), second)
	}
	onOther := strings.ReplaceAll(udpOnV6, dualStackTarget, other)
	t.Run("an address", func(t *testing.T) {
		t.Parallel()
		job := newRoutedJob(t)
		job.scan(names("open", "open", "open|filtered"))
		job.expect("IPv6 answers", names("open", "open", "open"), []string{udpOnV6, onOther}, nil)
		job.accept(udpOnV6)
		job.expect("nothing changes", names("open", "open", "open"), nil, nil)
		if state := job.state(); len(state.Incidents) != 1 || state.Incidents[onOther].Change.New != "open" {
			t.Fatalf("incidents %#v", state.Incidents)
		}
		job.expect("IPv6 is silent again", names("open", "open", "open|filtered"), nil, []string{onOther})
	})
	t.Run("a port", func(t *testing.T) {
		t.Parallel()
		otherPort := strings.ReplaceAll(udpPort, dualStackTarget, other)
		job := newRoutedJob(t)
		job.scan(names("closed", "open", "open|filtered"))
		job.expect("IPv6 answers", names("closed", "open", "open"), []string{udpPort, onOther}, nil)
		job.accept(udpPort)
		job.expect("nothing changes", names("closed", "open", "open"), nil, nil)
		job.expect("the port closes", names("closed", "open", "closed"), []string{udpPort, onOther}, nil)
		job.accept(udpPort)
		job.expect("IPv6 is silent again", names("closed", "open", "open|filtered"), []string{udpPort}, []string{onOther})
		if _, ok := job.state().Incidents[otherPort]; ok {
			t.Fatal("the other name has a port incident")
		}
	})
}

// A scope change that keeps a port of the old baseline keeps its states too.
func TestScopeChangeKeepsTheStateOfEachAddress(t *testing.T) {
	t.Parallel()
	withoutPort, withoutName := udpShown("closed", "closed"), udpShown("closed", "closed")
	withoutName.Units = slices.DeleteFunc(withoutName.Units, func(unit model.Unit) bool { return unit.Target == dualStackTarget })
	for name, candidate := range map[string]model.Snapshot{"the port": withoutPort, "the name": withoutName} {
		merged := mergeForScopeChange(udpShown("open", "open|filtered"), candidate)
		changes := diffForJob(merged, udpShown("open", "open"), false, dualStackJob(config.DNSComparisonAddressSensitive))
		if len(changes) != 1 || changes[0].Key != udpOnV6 || changes[0].Old != "open|filtered" || changes[0].New != "open" {
			t.Errorf("a candidate without %s: changes %#v", name, changes)
		}
	}
}

// While an address is skipped, a silent address that a scan reached tells
// nothing about the port that answered on the skipped one, and the other way
// around.
func TestSkippedAddressKeepsItsUDPState(t *testing.T) {
	t.Parallel()
	lost := func(v4, v6 string) model.Snapshot {
		return withListedAddress(shownWithoutRoute("udp", shown{dualStackV4: v4, dualStackV6: v6}, dualStackV6))
	}
	t.Run("an accepted port that answered on the scanned address", func(t *testing.T) {
		t.Parallel()
		job := newUDPJob(t, "open|filtered", "open|filtered")
		job.expect("IPv4 answers", udpShown("open", "open|filtered"), []string{udpPort}, nil)
		job.accept(udpPort)
		job.expect("the route is lost", lost("open", "open|filtered"), nil, nil)
		// The skipped address was silent, so no address answers now.
		job.expect("IPv4 is silent", lost("open|filtered", "open|filtered"), []string{udpPort}, nil)
	})
	t.Run("an accepted port that answered on the skipped address", func(t *testing.T) {
		t.Parallel()
		job := newUDPJob(t, "open|filtered", "open|filtered")
		job.expect("IPv6 answers", udpShown("open|filtered", "open"), []string{udpPort}, nil)
		job.accept(udpPort)
		job.expect("the route is lost", lost("open|filtered", "open"), nil, nil)
		job.expect("IPv4 answers", lost("open", "open"), []string{udpOnV4}, nil)
		job.expect("the route is back", udpShown("open", "open"), nil, nil)
	})
	t.Run("an accepted port that was silent on the skipped address", func(t *testing.T) {
		t.Parallel()
		job := newUDPJob(t, "open|filtered", "open|filtered")
		// No scan of this incident reaches IPv6, so accepting it says nothing
		// about the port there.
		job.expect("IPv4 answers without a route to IPv6", lost("open", "open|filtered"), []string{udpPort}, nil)
		job.accept(udpPort)
		job.expect("the route is back", udpShown("open", "open|filtered"), nil, nil)
		job.expect("IPv6 answers", udpShown("open", "open"), []string{udpOnV6}, nil)
	})
	for _, suppressed := range []bool{false, true} {
		t.Run(fmt.Sprintf("an address that became silent while its incident is open, suppressed %t", suppressed), func(t *testing.T) {
			t.Parallel()
			job := newUDPJob(t, "open", "closed")
			job.expect("IPv6 answers", udpShown("open", "open"), []string{udpOnV6}, nil)
			job.expect("IPv6 is silent", udpShown("open", "open|filtered"), nil, nil)
			if suppressed {
				job.suppress(udpOnV6)
			}
			// The skipped address was silent, so no address answers now.
			job.expect("the route is lost and IPv4 is silent", lost("open|filtered", "open|filtered"), []string{udpPort}, nil)
		})
	}
	t.Run("an open incident of a port that answered on the scanned address", func(t *testing.T) {
		t.Parallel()
		job := newUDPJob(t, "closed", "closed")
		job.expect("the port opens and answers on IPv4", udpShown("open", "open|filtered"), []string{udpPort}, nil)
		job.expect("the route is lost", lost("open", "open|filtered"), nil, nil)
		if got := changeValues(job.scan(lost("open|filtered", "open|filtered")), "changes-detected"); !slices.Equal(got, []string{udpPort + ": not-open -> open|filtered (warning)"}) {
			t.Fatalf("IPv4 is silent: detected %q", got)
		}
	})
	t.Run("an answer that waits for its confirmation", func(t *testing.T) {
		t.Parallel()
		job := dualStackJob(config.DNSComparisonAddressSensitive)
		job.Change.Confirmations = 3
		for _, before := range [][]string{{"open"}, {"open|filtered", "open"}, {"open|filtered", "open|filtered", "open"}} {
			state := dualStackState(udpShown("open", "closed"), job)
			for index, v6 := range before {
				finish(t, &state, job, fmt.Sprintf("scan-%d", index+1), udpShown("open", v6))
			}
			// The skipped address may still answer.
			for index := range 4 {
				if _, events, _ := finish(t, &state, job, fmt.Sprintf("lost-%d", index+1), lost("open|filtered", "open")); len(events) != 0 {
					t.Fatalf("after %q: events %#v", before, events)
				}
			}
		}
	})
	t.Run("an address that answers while its incident is open", func(t *testing.T) {
		t.Parallel()
		job := newUDPJob(t, "open", "open|filtered")
		job.expect("IPv6 answers", udpShown("open", "open"), []string{udpOnV6}, nil)
		job.expect("the route is lost and IPv4 is silent", lost("open|filtered", "open"), nil, nil)
		job.expect("the route is back", udpShown("open|filtered", "open"), nil, nil)
		job.expect("no address answers", udpShown("open|filtered", "open|filtered"), []string{udpPort}, []string{udpOnV6})
	})
}

// fakeUDPNmap reports UDP port 161 in the state that a file per address family
// next to the script has.
const fakeUDPNmap = `#!/bin/sh
address='192.0.2.10'; family=ipv4
for arg in "$@"; do
  case "$arg" in
    --version|-V) echo "Nmap version 7.95"; exit 0 ;;
    -6) address='2001:db8::10'; family=ipv6 ;;
  esac
done
read -r state < "${0%/*}/${family}"
printf '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="%s" addrtype="%s"/><ports>' "$address" "$family"
printf '<port protocol="udp" portid="161"><state state="%s"/></port>' "$state"
printf '</ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
`

// The scanner merges the state of a UDP port across the addresses of a name.
// Its result still has the state on each of them.
func TestScannedUDPStateIsComparedOnEachAddress(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "nmap")
	if err := os.WriteFile(path, []byte(fakeUDPNmap), 0o700); err != nil {
		t.Fatal(err)
	}
	n := scanner.New(path)
	n.Resolver = fakeDualStackResolver{}
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	job.TCP, job.UDP = nil, &config.Protocol{Ports: "161"}
	job = config.NormalizeJob(job)
	state := model.JobState{Pending: map[string]model.Pending{}, Incidents: map[string]model.Incident{}, Suppressed: map[string]int{}, SuppressedChanges: map[string]model.Change{}, FingerprintCandidates: map[string]model.ValueCount{}}
	for index, step := range []struct {
		v4, v6    string
		detected  []string
		recovered []string
	}{
		{v4: "open", v6: "open|filtered"},
		{v4: "open", v6: "open|filtered"},
		{v4: "open", v6: "open", detected: []string{udpOnV6 + ": open|filtered -> open (critical)"}},
		{v4: "open", v6: "open|filtered", recovered: []string{udpOnV6 + ": open -> open|filtered (critical)"}},
		{v4: "open", v6: "closed", detected: []string{udpOnV6 + ": open|filtered -> not-open (info)"}},
	} {
		for family, value := range map[string]string{"ipv4": step.v4, "ipv6": step.v6} {
			if err := os.WriteFile(filepath.Join(dir, family), []byte(value+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		snapshot, err := n.Scan(t.Context(), job)
		if err != nil {
			t.Fatal(err)
		}
		_, events, _ := finish(t, &state, job, fmt.Sprintf("scan-%d", index+1), snapshot)
		if detected, recovered := changeValues(events, "changes-detected"), changeValues(events, "changes-recovered"); !slices.Equal(detected, step.detected) || !slices.Equal(recovered, step.recovered) {
			t.Fatalf("scan %d: detected %q and recovered %q, want %q and %q", index+1, detected, recovered, step.detected, step.recovered)
		}
	}
}
