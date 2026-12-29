import assert from 'node:assert/strict'
import test from 'node:test'
import { formatCoverageNote, formatHistoryTick, summarizeHistoryWindow } from '../src/traffic-stats.ts'

test('summarizeHistoryWindow uses time-weighted average instead of equal bucket mean', () => {
  // 359 quiet 60s buckets + 1 partial 2s tail bucket with a 500 Mbps burst (125 MB).
  const baseMs = Date.parse('2026-12-29T00:00:00Z')
  const pts = Array.from({ length: 359 }, (_, i) => ({
    time: new Date(baseMs + i * 60_000).toISOString(),
    rx_bytes: 0,
    tx_bytes: 0,
    sampled_seconds: 60,
  }))
  pts.push({
    time: new Date(baseMs + 359 * 60_000).toISOString(),
    rx_bytes: 125_000_000,
    tx_bytes: 12_500_000,
    sampled_seconds: 2,
  })

  const sum = summarizeHistoryWindow(pts, 60)
  const expectedRx = (125_000_000 * 8) / (359 * 60 + 2)
  const expectedTx = (12_500_000 * 8) / (359 * 60 + 2)

  assert.equal(sum.points.length, 360)
  assert.equal(sum.totalBytes.rx_bytes, 125_000_000)
  assert.equal(sum.totalBytes.tx_bytes, 12_500_000)
  assert.ok(Math.abs(sum.avg.rx_bps - expectedRx) < 1e-6, `avg rx=${sum.avg.rx_bps} want ${expectedRx}`)
  assert.ok(Math.abs(sum.avg.tx_bps - expectedTx) < 1e-6, `avg tx=${sum.avg.tx_bps} want ${expectedTx}`)
  assert.equal(sum.peak.rx_bps, 500_000_000)
  assert.equal(sum.sampledSeconds, 359 * 60 + 2)
})

test('summarizeHistoryWindow supports dual-WAN single link and compare projections', () => {
  const pts = [
    {
      time: '2026-12-29T01:00:00Z',
      rx_bytes: 3000,
      tx_bytes: 900,
      sampled_seconds: 60,
      wans: {
        wan1: { rx_bytes: 2000, tx_bytes: 600 },
        wan2: { rx_bytes: 1000, tx_bytes: 300 },
      },
    },
    {
      time: '2026-12-29T01:01:00Z',
      rx_bytes: 1500,
      tx_bytes: 450,
      sampled_seconds: 30,
      wans: {
        wan1: { rx_bytes: 1000, tx_bytes: 300 },
        wan2: { rx_bytes: 500, tx_bytes: 150 },
      },
    },
  ]

  const wan2 = summarizeHistoryWindow(pts, 60, 'wan2', ['wan1', 'wan2'], 'rx_bps')
  assert.deepEqual(wan2.totalBytes, { rx_bytes: 1500, tx_bytes: 450 })
  assert.ok(Math.abs(wan2.avg.rx_bps - (1500 * 8) / 90) < 1e-6)

  const cmp = summarizeHistoryWindow(pts, 60, 'compare', ['wan1', 'wan2'], 'tx_bps')
  assert.deepEqual(cmp.totalBytes, { rx_bytes: 900, tx_bytes: 450 })
  assert.ok(Math.abs(cmp.avg.rx_bps - (900 * 8) / 90) < 1e-6)
  assert.ok(Math.abs(cmp.avg.tx_bps - (450 * 8) / 90) < 1e-6)

  // Before WAN2 was added there was no WAN2 sample, even at zero speed.
  delete pts[0].wans.wan2
  const ids = ['wan1', 'wan2']
  assert.equal(summarizeHistoryWindow(pts, 60, 'wan2', ids).sampledSeconds, 30)
  assert.equal(summarizeHistoryWindow(pts, 60, 'compare', ids).sampledSeconds, 30)
  assert.equal(summarizeHistoryWindow(pts, 60, 'wan1', ids).sampledSeconds, 90)
  assert.equal(summarizeHistoryWindow(pts.slice(0, 1), 60, 'wan2', ids).avg, undefined)
})

test('formatHistoryTick includes MM/DD when a 6h window spans midnight', () => {
  const sample = new Date(2026, 11, 29, 2, 15, 0)
  assert.equal(formatHistoryTick(sample, '6h', false), '02:15')
  assert.equal(formatHistoryTick(sample, '6h', true), '12/29 02:15')
  assert.equal(formatHistoryTick(sample, '24h', false), '12/29 02:15')
  assert.equal(formatHistoryTick(sample, 'live', true), '02:15:00')

  const crossMidnight = summarizeHistoryWindow([
    { time: new Date(2026, 11, 28, 22, 0, 0).toISOString(), rx_bytes: 600, tx_bytes: 60, sampled_seconds: 60 },
    { time: new Date(2026, 11, 29, 3, 59, 0).toISOString(), rx_bytes: 600, tx_bytes: 60, sampled_seconds: 60 },
  ])
  assert.equal(crossMidnight.spansCalendarDay, true)
  // 358 minutes missing between the first and last buckets.
  assert.equal(crossMidnight.sampledSeconds, 120)
  assert.equal(formatCoverageNote('6h', crossMidnight.sampledSeconds), '已采集 2 分钟')
  assert.equal(crossMidnight.avg.rx_bps, 80)
})

test('formatCoverageNote uses actual sample time and tolerates partial tail buckets', () => {
  assert.equal(formatCoverageNote('6h', 21600), '')
  assert.equal(formatCoverageNote('6h', 21450), '')
  assert.equal(formatCoverageNote('6h', 7500), '已采集 2 小时 5 分')
  assert.equal(formatCoverageNote('1h', 1200), '已采集 20 分钟')
  assert.equal(formatCoverageNote('all', 1200), '')
  assert.equal(formatCoverageNote('live', 60), '')
  assert.equal(formatCoverageNote('6h', summarizeHistoryWindow(null).sampledSeconds), '')
})

test('non-finite history values fall back independently without poisoning totals', () => {
  const time = '2026-12-29T00:00:00Z'
  const summary = summarizeHistoryWindow([
    { time, sampled_seconds: Infinity, rx_bytes: NaN, tx_bytes: 60 },
    { time, sampled_seconds: NaN, rx_bytes: 120, tx_bytes: Infinity },
  ], Infinity)
  assert.equal(summary.sampledSeconds, 120)
  assert.deepEqual(summary.totalBytes, { rx_bytes: 120, tx_bytes: 60 })
  assert.deepEqual(summary.avg, { rx_bps: 8, tx_bps: 4 })
  assert.deepEqual(summary.peak, { rx_bps: 16, tx_bps: 8 })
})
