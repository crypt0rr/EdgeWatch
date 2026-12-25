package store

import (
	"context"
	"strings"
	"time"
)

// HostJobCoverage is what the newest successful scan of one job recorded for
// an address.
type HostJobCoverage struct {
	JobID     string
	Job       string
	ScanID    string
	ScannedAt time.Time
	TCP       *HostPortCounts
	UDP       *HostPortCounts
}

// HostPortCounts counts the ports of one protocol with a positive state. It
// is nil in HostJobCoverage when the scan did not cover the protocol.
type HostPortCounts struct {
	Open         int
	OpenFiltered int
}

// hostJobCoverageSQL finds, for each job of the tenant that is not archived,
// its newest successful scan, and looks the addresses up in that scan only.
// The joins are in this order on purpose: an address that a job scans every
// hour has a scan_hosts row for each retained scan, so starting from the
// address would read thousands of rows for one page of hosts.
const hostJobCoverageSQL = `SELECT h.address,j.id,j.name,s.id,s.finished_at,h.tcp_present,h.tcp_open_ports,h.tcp_open_filtered_ports,h.udp_present,h.udp_open_ports,h.udp_open_filtered_ports
FROM jobs AS j
CROSS JOIN scans AS s ON s.id=(
 SELECT candidate.id FROM scans AS candidate
 WHERE candidate.tenant_id=j.tenant_id AND candidate.job_id=j.id AND candidate.status='success'
 ORDER BY candidate.finished_at DESC,candidate.id DESC LIMIT 1
) AND s.tenant_id=j.tenant_id
CROSS JOIN scan_hosts AS h ON h.scan_id=s.id AND h.address IN (?)
WHERE j.tenant_id=? AND j.archived=0
 AND NOT EXISTS (SELECT 1 FROM job_history_purges AS purge WHERE purge.tenant_id=j.tenant_id AND purge.job_id=j.id)
ORDER BY s.finished_at DESC,j.id`

func hostJobCoverageQuery(tenantID string, addresses []string) (string, []any) {
	args := make([]any, 0, len(addresses)+1)
	for _, address := range addresses {
		args = append(args, address)
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(addresses)), ",")
	return strings.Replace(hostJobCoverageSQL, "IN (?)", "IN ("+placeholders+")", 1), append(args, tenantID)
}

// ListHostJobCoverage returns, for each address, the jobs of the tenant that
// cover it now: those that are not archived and whose newest successful scan
// has a result for the address, the most recent scan first. The host
// inventory keeps only the newest result of an address across all jobs, so
// this is how a caller finds what the other jobs saw there. The addresses are
// those of one page of the inventory.
func (ts *TenantStore) ListHostJobCoverage(ctx context.Context, addresses []string) (map[string][]HostJobCoverage, error) {
	if err := ts.ready(); err != nil {
		return nil, err
	}
	result := make(map[string][]HostJobCoverage, len(addresses))
	if len(addresses) == 0 {
		return result, nil
	}
	statement, args := hostJobCoverageQuery(ts.scope.id, addresses)
	rows, err := ts.store.reader().QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var address, finished string
		var item HostJobCoverage
		var tcp, udp HostPortCounts
		var hasTCP, hasUDP bool
		if err := rows.Scan(&address, &item.JobID, &item.Job, &item.ScanID, &finished, &hasTCP, &tcp.Open, &tcp.OpenFiltered, &hasUDP, &udp.Open, &udp.OpenFiltered); err != nil {
			return nil, err
		}
		item.ScannedAt = scanTime(finished)
		if hasTCP {
			item.TCP = &tcp
		}
		if hasUDP {
			item.UDP = &udp
		}
		result[address] = append(result[address], item)
	}
	return result, rows.Err()
}
