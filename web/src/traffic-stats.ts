import type { t } from './i18n'
import type { Rate } from './model'

export type TrafficDirection = 'rx_bps' | 'tx_bps'
export type TrafficRange = keyof typeof t.ranges

export interface HistoryPoint {
  time: string
  rx_bytes: number
  tx_bytes: number
  sampled_seconds?: number
  wans?: Record<string, { rx_bytes: number; tx_bytes: number }>
}

export interface HistoryWindowSummary {
  points: Rate[]
  avg?: { rx_bps: number; tx_bps: number }
  peak?: { rx_bps: number; tx_bps: number }
  totalBytes: { rx_bytes: number; tx_bytes: number }
  sampledSeconds: number
  spansCalendarDay: boolean
}

const TARGET_WINDOW_SECONDS: Partial<Record<TrafficRange, number>> = {
  '1h': 3600,
  '6h': 21600,
  '24h': 86400,
}

function finiteBytes(value: number): number {
  return Number.isFinite(value) ? Math.max(0, value) : 0
}

// Projects history buckets into rate points and computes time-weighted averages
// (totalBytes * 8 / totalSampledSeconds) so partial tail buckets (e.g. a 2 s
// current-minute sample) cannot distort 1h / 6h / 24h average speed.
export function summarizeHistoryWindow(
  rawPoints: HistoryPoint[] | null | undefined,
  bucketSeconds = 60,
  wanView = 'all',
  wanIDs: string[] = [],
  compareDir: TrafficDirection = 'rx_bps',
): HistoryWindowSummary {
  const pts = rawPoints ?? []
  const fallbackSec = Number.isFinite(bucketSeconds) && bucketSeconds > 0 ? bucketSeconds : 60
  const multiWAN = wanIDs.length > 1
  const isCompare = multiWAN && wanView === 'compare'
  const byteKey = compareDir === 'rx_bps' ? 'rx_bytes' : 'tx_bytes'
  const [id0, id1] = wanIDs

  const points: Rate[] = []
  let totalRxBytes = 0
  let totalTxBytes = 0
  let totalSec = 0
  let rxPeak = 0
  let txPeak = 0

  for (const p of pts) {
    const sampled = p.sampled_seconds ?? fallbackSec
    const sec = Number.isFinite(sampled) && sampled > 0 ? sampled : fallbackSec
    // In compare mode the two series represent WAN1 and WAN2 in the same direction.
    const source = !multiWAN || wanView === 'all' ? p : p.wans?.[wanView]
    const a = isCompare ? p.wans?.[id0] : source
    const b = isCompare ? p.wans?.[id1] : source
    if (!a || !b) continue
    const rxBytes = finiteBytes(a[isCompare ? byteKey : 'rx_bytes'])
    const txBytes = finiteBytes(b[isCompare ? byteKey : 'tx_bytes'])

    const rxBps = (rxBytes * 8) / sec
    const txBps = (txBytes * 8) / sec
    points.push({ time: p.time, rx_bps: rxBps, tx_bps: txBps })

    totalRxBytes += rxBytes
    totalTxBytes += txBytes
    totalSec += sec
    if (rxBps > rxPeak) rxPeak = rxBps
    if (txBps > txPeak) txPeak = txBps
  }

  if (!points.length) {
    return { points, totalBytes: { rx_bytes: 0, tx_bytes: 0 }, sampledSeconds: 0, spansCalendarDay: false }
  }
  return {
    points,
    avg: { rx_bps: (totalRxBytes * 8) / totalSec, tx_bps: (totalTxBytes * 8) / totalSec },
    peak: { rx_bps: rxPeak, tx_bps: txPeak },
    totalBytes: { rx_bytes: totalRxBytes, tx_bytes: totalTxBytes },
    sampledSeconds: totalSec,
    spansCalendarDay: new Date(points[0].time).toDateString() !== new Date(points[points.length - 1].time).toDateString(),
  }
}

export function formatHistoryTick(d: Date, range: TrafficRange, spansCalendarDay = false): string {
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  if (range === 'live') {
    const ss = String(d.getSeconds()).padStart(2, '0')
    return `${hh}:${mm}:${ss}`
  }
  if (range === '24h' || range === 'all' || spansCalendarDay) {
    const mo = String(d.getMonth() + 1).padStart(2, '0')
    const da = String(d.getDate()).padStart(2, '0')
    return `${mo}/${da} ${hh}:${mm}`
  }
  return `${hh}:${mm}`
}

export function formatCoverageNote(range: TrafficRange, sampledSeconds: number): string {
  const target = TARGET_WINDOW_SECONDS[range]
  if (!target || !Number.isFinite(sampledSeconds) || sampledSeconds <= 0) return ''
  // Ignore tiny minute-boundary jitter (< 3 min short of target).
  if (sampledSeconds >= target - 180) return ''
  const mins = Math.max(1, Math.round(sampledSeconds / 60))
  const h = Math.floor(mins / 60)
  const m = mins % 60
  if (h > 0 && m > 0) return `已采集 ${h} 小时 ${m} 分`
  if (h > 0) return `已采集 ${h} 小时`
  return `已采集 ${m} 分钟`
}

// formatCounterSince renders the start instant of the WAN cumulative byte
// counters (rx_bytes_total / tx_bytes_total) reported by the router. The
// counters are kernel interface counters: they start at zero when the WAN
// interface is created (redial, link flap, reboot) and are not reset by a
// plugin update. When the router could not observe the real start (first
// reading after a plugin update), the instant is flagged as "no later than".
export function formatCounterSince(since?: string, estimated?: boolean, now: Date = new Date()): string {
  const raw = (since ?? '').trim()
  if (!raw || raw.startsWith('0001-')) return ''
  const d = new Date(raw)
  if (Number.isNaN(d.getTime()) || d.getFullYear() < 2000) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}`
  const date = `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
  const stamp = d.getFullYear() === now.getFullYear() ? `${date} ${time}` : `${d.getFullYear()}-${date} ${time}`
  return estimated ? `累计起点不晚于 ${stamp}` : `累计自 ${stamp} 起`
}
