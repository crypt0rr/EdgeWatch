package store

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
)

func coverageHost(address string, protocols ...model.ProtocolObservation) model.HostObservation {
	return model.HostObservation{Address: address, AddressFamily: "IPv4", Protocols: protocols}
}

func coverageProtocol(protocol, state string, ports ...int) model.ProtocolObservation {
	observation := model.ProtocolObservation{Protocol: protocol, ScannedPorts: "1-1024", ScannedPortCount: 1024}
	for _, port := range ports {
		observation.Ports = append(observation.Ports, model.PortObservation{Port: port, State: state})
	}
	return observation
}

func saveCoverageScan(t *testing.T, s *Store, id string, job JobRecord, finished time.Time, status string, hosts ...model.HostObservation) {
	t.Helper()
	scan := fixtureScan(id, job.ID, job.Job.Name, finished, hosts)
	scan.Status = status
	if err := s.System().SaveScan(context.Background(), scan); err != nil {
		t.Fatal(err)
	}
}

func TestListHostJobCoverage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	jobs := map[string]JobRecord{}
	for _, name := range []string{"tcp-hourly", "udp-weekly", "no-longer-covers", "failed-newest", "archived", "never-ran"} {
		job, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{Name: name, Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"198.51.100.0/28"}, TCP: &config.Protocol{Ports: "1-1024", Mode: "connect"}}))
		if err != nil {
			t.Fatal(err)
		}
		jobs[name] = job
	}
	const address, other, uncovered = "198.51.100.10", "198.51.100.11", "198.51.100.12"
	base := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

	saveCoverageScan(t, s, "tcp-old", jobs["tcp-hourly"], base, "success", coverageHost(address, coverageProtocol("tcp", "open", 22, 80, 443)))
	saveCoverageScan(t, s, "tcp-new", jobs["tcp-hourly"], base.Add(5*time.Hour), "success", coverageHost(address, coverageProtocol("tcp", "open", 443)), coverageHost(other, coverageProtocol("tcp", "closed", 22)))
	saveCoverageScan(t, s, "udp-new", jobs["udp-weekly"], base.Add(time.Hour), "success", coverageHost(address, coverageProtocol("udp", "open|filtered", 53, 123)))
	// The newest successful scan of this job no longer has the address.
	saveCoverageScan(t, s, "moved-old", jobs["no-longer-covers"], base, "success", coverageHost(address, coverageProtocol("tcp", "open", 8080)))
	saveCoverageScan(t, s, "moved-new", jobs["no-longer-covers"], base.Add(2*time.Hour), "success", coverageHost(other, coverageProtocol("tcp", "open", 8080)))
	// A failed scan does not replace the last successful one.
	saveCoverageScan(t, s, "failed-old", jobs["failed-newest"], base.Add(3*time.Hour), "success", coverageHost(address, coverageProtocol("tcp", "closed", 25), coverageProtocol("udp", "open", 161)))
	saveCoverageScan(t, s, "failed-new", jobs["failed-newest"], base.Add(4*time.Hour), "failed", coverageHost(address, coverageProtocol("tcp", "open", 25)))
	saveCoverageScan(t, s, "archived-new", jobs["archived"], base.Add(6*time.Hour), "success", coverageHost(address, coverageProtocol("tcp", "open", 21)))
	if err := defaultTenant(s).SetJobArchived(ctx, jobs["archived"].ID, true); err != nil {
		t.Fatal(err)
	}

	coverage, err := defaultTenant(s).ListHostJobCoverage(ctx, []string{address, other, uncovered})
	if err != nil {
		t.Fatal(err)
	}
	describe := func(items []HostJobCoverage) []string {
		var described []string
		for _, item := range items {
			if want := jobs[item.Job].ID; item.JobID != want {
				t.Errorf("job %s has ID %s, want %s", item.Job, item.JobID, want)
			}
			text := fmt.Sprintf("%s %s %s", item.Job, item.ScanID, item.ScannedAt.Format("15:04"))
			if item.TCP != nil {
				text += fmt.Sprintf(" tcp=%d/%d", item.TCP.Open, item.TCP.OpenFiltered)
			}
			if item.UDP != nil {
				text += fmt.Sprintf(" udp=%d/%d", item.UDP.Open, item.UDP.OpenFiltered)
			}
			described = append(described, text)
		}
		return described
	}
	for lookup, want := range map[string][]string{
		address:   {"tcp-hourly tcp-new 13:00 tcp=1/0", "failed-newest failed-old 11:00 tcp=0/0 udp=1/0", "udp-weekly udp-new 09:00 udp=0/2"},
		other:     {"tcp-hourly tcp-new 13:00 tcp=0/0", "no-longer-covers moved-new 10:00 tcp=1/0"},
		uncovered: nil,
	} {
		if got := describe(coverage[lookup]); !reflect.DeepEqual(got, want) {
			t.Errorf("coverage of %s = %q, want %q", lookup, got, want)
		}
	}

	if empty, err := defaultTenant(s).ListHostJobCoverage(ctx, nil); err != nil || len(empty) != 0 {
		t.Fatalf("coverage of no addresses = %v, %v", empty, err)
	}
}

// The query reads one scan for each job and looks the addresses up in it, so
// its cost does not grow with the scans that the retention time keeps.
func TestHostJobCoverageReadsOnlyTheNewestScanOfEachJob(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	statement, args := hostJobCoverageQuery(DefaultTenantID, []string{"198.51.100.10", "198.51.100.11"})
	plan := explainPlan(t, s.DB, statement, args...)
	joined := strings.Join(plan, "\n")
	for _, want := range []string{
		"SEARCH j USING",
		// This index holds a job's scans newest first with their status, so
		// the subquery stops at the first successful one.
		"SEARCH candidate USING COVERING INDEX " + scansJobHistoryIndex + " (job_id=?)",
		"SEARCH s USING COVERING INDEX " + scansIdentityIndex,
		"(scan_id=? AND address=?)",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("the plan has no step %q:\n%s", want, joined)
		}
	}
	for _, step := range plan {
		if strings.HasPrefix(step, "SCAN ") {
			t.Errorf("the plan reads a whole table: %s", step)
		}
	}
	if strings.Count(joined, "TEMP B-TREE") != 1 {
		t.Errorf("only the final order may sort:\n%s", joined)
	}
}
