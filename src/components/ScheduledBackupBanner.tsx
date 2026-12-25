import { AlertTriangle } from 'lucide-react'
import type { ScheduledBackupStatus } from '../generated/api-types'
import { formatDateTime } from '../format'

/**
 * Warns that the daemon's latest scheduled backup failed, with its reason and
 * the newest good backup, which the failure leaves in the backup directory, or
 * that backups stopped without a failure. Renders nothing while scheduled
 * backups are off or the latest one succeeded in time.
 */
export function ScheduledBackupBanner({ backups }: { backups?: ScheduledBackupStatus }) {
  if (!backups) return null
  const newest = backups.last_success_at ? `The newest good backup, ${backups.last_backup ?? 'unnamed'}, is from ${formatDateTime(backups.last_success_at)}.` : 'No scheduled backup has succeeded yet.'
  if (backups.consecutive_failures < 1) {
    if (backups.overdue) {
      const since = backups.last_success_at ? ' That is more than two backup intervals ago.' : backups.first_run_at ? ` The first one was planned for ${formatDateTime(backups.first_run_at)}.` : ''
      return <div className="legacy-banner" role="status">
        <AlertTriangle size={17} />
        <span><strong>Scheduled backups are overdue.</strong> {newest}{since} Check that EdgeWatch runs at the times in backup.schedule ({backups.schedule}); edgewatch health reports the same status.</span>
      </div>
    }
    if (backups.last_success_at || !backups.next_run_at) return null
    return <div className="legacy-banner" role="status">
      <span>No scheduled backup has succeeded yet. The first attempt is scheduled for {formatDateTime(backups.next_run_at)}. Confirm that it completes before relying on this directory for recovery.</span>
    </div>
  }
  const failed = backups.consecutive_failures === 1 ? 'The latest scheduled backup failed' : `The last ${backups.consecutive_failures} scheduled backups failed`
  const when = backups.last_failure_at ? `, last at ${formatDateTime(backups.last_failure_at)}` : ''
  const reason = backups.last_error ? `: ${backups.last_error}` : ''
  return <div className="legacy-banner" role="status">
    <AlertTriangle size={17} />
    <span><strong>Scheduled backups are failing.</strong> {failed}{when}{reason}. {newest} Check {backups.directory} on the EdgeWatch host; edgewatch health reports the same status.</span>
  </div>
}
