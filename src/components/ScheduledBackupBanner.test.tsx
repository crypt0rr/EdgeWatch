/** @vitest-environment jsdom */

import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { ScheduledBackupStatus } from '../generated/api-types'
import { ScheduledBackupBanner } from './ScheduledBackupBanner'

const healthy: ScheduledBackupStatus = { directory: '/var/lib/edgewatch/backups', schedule: '0 3 * * *', keep: 7, last_success_at: '2026-10-01T03:00:00Z', last_backup: 'edgewatch-scheduled-20261001T030000Z.db', consecutive_failures: 0 }

describe('ScheduledBackupBanner', () => {
  it('renders nothing while scheduled backups are off or succeed', () => {
    const { container } = render(<><ScheduledBackupBanner /><ScheduledBackupBanner backups={healthy} /></>)
    expect(container).toBeEmptyDOMElement()
  })

  it('shows when the first scheduled backup is due without claiming it succeeded', () => {
    render(<ScheduledBackupBanner backups={{ directory: '/backups', schedule: '0 3 * * *', keep: 7, next_run_at: '2026-10-02T03:00:00Z', consecutive_failures: 0 }} />)
    const notice = screen.getByRole('status')
    expect(notice).toHaveTextContent('No scheduled backup has succeeded yet.')
    expect(notice).toHaveTextContent('The first attempt is scheduled for')
    expect(notice).toHaveTextContent('Confirm that it completes before relying on this directory for recovery.')
    expect(notice).not.toHaveTextContent('Scheduled backups are failing.')
  })

  it('warns while the newest good backup is overdue, until the next one succeeds', () => {
    const { container, rerender } = render(<ScheduledBackupBanner backups={{ ...healthy, next_run_at: '2026-10-22T03:00:00Z', overdue: true }} />)
    const banner = screen.getByRole('status')
    expect(banner).toHaveTextContent('Scheduled backups are overdue. The newest good backup, edgewatch-scheduled-20261001T030000Z.db, is from')
    expect(banner).toHaveTextContent('That is more than two backup intervals ago. Check that EdgeWatch runs at the times in backup.schedule (0 3 * * *)')
    expect(banner).not.toHaveTextContent('failing')
    rerender(<ScheduledBackupBanner backups={{ ...healthy, last_success_at: '2026-10-22T03:00:00Z', next_run_at: '2026-10-23T03:00:00Z' }} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('warns when the first planned backup passed without a success', () => {
    render(<ScheduledBackupBanner backups={{ directory: '/backups', schedule: '0 3 * * *', keep: 7, first_run_at: '2026-10-02T03:00:00Z', next_run_at: '2026-10-04T03:00:00Z', consecutive_failures: 0, overdue: true }} />)
    const banner = screen.getByRole('status')
    expect(banner).toHaveTextContent('Scheduled backups are overdue. No scheduled backup has succeeded yet. The first one was planned for')
    expect(banner).not.toHaveTextContent('The first attempt is scheduled for')
  })

  it('reports a failure rather than the overdue backup that follows from it', () => {
    render(<ScheduledBackupBanner backups={{ ...healthy, consecutive_failures: 4, overdue: true }} />)
    expect(screen.getByRole('status')).toHaveTextContent('Scheduled backups are failing. The last 4 scheduled backups failed. The newest good backup,')
    expect(screen.getByRole('status')).not.toHaveTextContent('overdue')
  })

  it('names the failure, its reason, and the newest good backup', () => {
    render(<ScheduledBackupBanner backups={{ ...healthy, consecutive_failures: 1, last_failure_at: '2026-10-02T03:00:00Z', last_error: 'output directory: no space left on device' }} />)
    const banner = screen.getByRole('status')
    expect(banner).toHaveTextContent('Scheduled backups are failing.')
    expect(banner).toHaveTextContent('The latest scheduled backup failed, last at')
    expect(banner).toHaveTextContent(': output directory: no space left on device.')
    expect(banner).toHaveTextContent('The newest good backup, edgewatch-scheduled-20261001T030000Z.db, is from')
    expect(banner).toHaveTextContent('Check /var/lib/edgewatch/backups on the EdgeWatch host')
  })

  it('counts repeated failures and says when no backup has succeeded', () => {
    render(<ScheduledBackupBanner backups={{ directory: '/backups', schedule: '0 3 * * *', keep: 7, consecutive_failures: 3 }} />)
    const banner = screen.getByRole('status')
    expect(banner).toHaveTextContent('The last 3 scheduled backups failed. No scheduled backup has succeeded yet.')
  })

  it('names an unnamed newest backup', () => {
    render(<ScheduledBackupBanner backups={{ directory: '/backups', schedule: '0 3 * * *', keep: 7, consecutive_failures: 1, last_success_at: '2026-10-01T03:00:00Z' }} />)
    expect(screen.getByRole('status')).toHaveTextContent('The newest good backup, unnamed, is from')
  })
})
