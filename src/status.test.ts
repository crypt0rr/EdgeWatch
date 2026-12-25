import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { changeKindLabel, changeTargetLabel, changeWindowCounted, changeWindowPresentation, deliveryFailureLabel, hostHasNoRoute, hostPortsLabel, hostStatusLabel, jobStatePresentation, scanOutcomeTone, severityLabel, severityTone, statusReasonLabel } from './status'

describe('shared status presentation', () => {
  it('uses consistent job labels and tones', () => {
    expect(jobStatePresentation(false, true)).toEqual({ label: 'Scheduled', tone: 'green' })
    expect(jobStatePresentation(false, false)).toEqual({ label: 'Paused', tone: 'amber' })
    expect(jobStatePresentation(true, false)).toEqual({ label: 'Archived', tone: 'gray' })
  })

  it('labels a change window by its review first and by its status after that', () => {
    const window = { status: 'expired', review_state: 'none', end_reason: 'expired', closed_at: '2026-10-25T03:00:00Z' }
    expect(changeWindowPresentation({ ...window, review_state: 'due' })).toEqual({ label: 'Review due', tone: 'amber' })
    expect(changeWindowPresentation({ ...window, review_state: 'reviewed' })).toEqual({ label: 'Reviewed', tone: 'green' })
    expect(changeWindowPresentation(window)).toEqual({ label: 'Expired', tone: 'gray' })
    expect(changeWindowPresentation({ status: 'expired', review_state: 'none', closed_at: null })).toEqual({ label: 'Expired', tone: 'gray' })
    expect(changeWindowPresentation({ ...window, status: 'cancelled' })).toEqual({ label: 'Cancelled', tone: 'gray' })
    expect(changeWindowPresentation({ status: 'scheduled', review_state: 'none', closed_at: null })).toEqual({ label: 'Scheduled', tone: 'blue' })
    expect(changeWindowPresentation({ status: 'active', review_state: 'none', closed_at: null })).toEqual({ label: 'Active', tone: 'amber' })
    expect(changeWindowPresentation({ ...window, status: 'other' })).toEqual({ label: 'Closed', tone: 'gray' })
  })

  it('knows the changes of a window only after it closed', () => {
    const window = { status: 'expired', review_state: 'none', closed_at: '2026-10-25T03:00:00Z' }
    expect(changeWindowCounted({ ...window, end_reason: 'expired' })).toBe(true)
    expect(changeWindowCounted({ ...window, status: 'cancelled', end_reason: 'cancelled' })).toBe(true)
    expect(changeWindowCounted({ ...window, status: 'cancelled', end_reason: 'cancelled-before-start' })).toBe(false)
    expect(changeWindowCounted({ ...window, closed_at: null })).toBe(false)
  })

  it('emphasizes failed scans while keeping canceled and incomplete scans neutral', () => {
    expect(scanOutcomeTone('success')).toBe('success')
    expect(scanOutcomeTone('failed')).toBe('fail')
    expect(scanOutcomeTone('canceled')).toBe('neutral')
    expect(scanOutcomeTone('cancelled')).toBe('neutral')
    expect(scanOutcomeTone('incomplete')).toBe('neutral')
  })

  it('treats timeouts as failures unless a resumable attempt saved its progress', () => {
    expect(scanOutcomeTone('timed_out')).toBe('fail')
    expect(scanOutcomeTone({ status: 'timed_out', resumable: true, cycle_status: 'failed' })).toBe('fail')
    expect(scanOutcomeTone({ status: 'timed_out', resumable: true, cycle_status: 'paused' })).toBe('neutral')
    expect(scanOutcomeTone({ status: 'failed', resumable: true, cycle_status: 'paused' })).toBe('neutral')
    expect(scanOutcomeTone({ status: 'failed', resumable: false, cycle_status: 'paused' })).toBe('fail')
    expect(scanOutcomeTone({ status: 'canceled', resumable: true, cycle_status: 'paused' })).toBe('neutral')
  })

  it('turns change identifiers into readable labels', () => {
    expect(changeKindLabel('Port_closed')).toBe('Port closed')
    expect(changeKindLabel('dns')).toBe('DNS')
    expect(changeKindLabel('host')).toBe('Host state')
    expect(changeKindLabel('service')).toBe('Service')
    expect(changeKindLabel('port', 'closed', 'open')).toBe('Port opened')
    expect(changeKindLabel('port', 'open', 'not-open')).toBe('Port closed')
    expect(changeKindLabel('other_change')).toBe('Other change')
  })

  it('labels a port that opened or closed on one address of a DNS target', () => {
    expect(changeKindLabel('port-address', 'not-open', 'open')).toBe('Port opened on address')
    expect(changeKindLabel('port-address', 'not-open', 'open|filtered')).toBe('Port opened on address')
    expect(changeKindLabel('port-address', 'open', 'not-open')).toBe('Port closed on address')
    expect(changeKindLabel('port-address')).toBe('Port on address')
    expect(changeTargetLabel({ target: 'edge.example', address: '2001:db8::10' })).toBe('edge.example (2001:db8::10)')
    expect(changeTargetLabel({ target: '192.0.2.10' })).toBe('192.0.2.10')
  })

  it('uses explicit readable labels for lower-case severity and host states', () => {
    expect(severityLabel('critical')).toBe('Critical')
    expect(severityLabel('warning')).toBe('Warning')
    expect(severityTone('critical')).toBe('red')
    expect(severityTone('warning')).toBe('amber')
    expect(severityTone('info')).toBe('gray')
    expect(hostStatusLabel('no-response')).toBe('No response')
    expect(hostStatusLabel('up')).toBe('Up')
  })

  it('tells an address without a network route from one without open ports', () => {
    const scanned = { open_ports: 0, open_filtered_ports: 0 }
    expect(hostHasNoRoute({})).toBe(false)
    expect(hostPortsLabel({ open_ports: 1, open_filtered_ports: 2 })).toBe('3 positive ports')
    expect(hostPortsLabel({ ...scanned, status_reason: 'no-response' })).toBe('0 positive ports')

    const skipped = { ...scanned, status_reason: 'no-local-route' }
    expect(hostHasNoRoute(skipped)).toBe(true)
    expect(hostPortsLabel(skipped)).toBe('No network route')
    expect(hostPortsLabel({ ...skipped, open_ports: 1 })).toBe('No network route · 1 positive ports')

    expect(statusReasonLabel('no-local-route')).toBe('EdgeWatch has no network route to this address')
    expect(statusReasonLabel('scan-complete')).toBe('full-range scan complete')
    expect(statusReasonLabel('no-link-response')).toBe('no answer at this address on the local network')
    expect(statusReasonLabel('nmap-host-timeout')).toBe('nmap-host-timeout')
    expect(statusReasonLabel()).toBeUndefined()
  })

  it('says why a delivery failed for every class that the server knows', () => {
    const source = readFileSync('internal/store/notification_delivery.go', 'utf8')
    const classes = [...source.matchAll(/^\tDeliveryClass\w+\s*= "(\w+)"$/gm)].map(match => match[1])
    expect(classes).toContain('credentials')
    expect(classes).toContain('provider')
    const labels = classes.filter(name => name !== 'provider').map(name => deliveryFailureLabel({ last_error_class: name, last_error_code: 'delivery_failed' }))
    expect(labels).not.toContain('delivery_failed')
    expect(new Set(labels).size).toBe(classes.length - 1)
  })

  it('shows the error code of a failure without a class that has a label', () => {
    expect(deliveryFailureLabel({ last_error_class: 'provider', last_error_code: 'delivery_failed' })).toBe('delivery_failed')
    expect(deliveryFailureLabel({ last_error_class: 'added_later', last_error_code: 'delivery_failed' })).toBe('delivery_failed')
    expect(deliveryFailureLabel({ last_error_code: 'destination_excluded' })).toBe('destination_excluded')
    expect(deliveryFailureLabel({})).toBe('')
  })
})
