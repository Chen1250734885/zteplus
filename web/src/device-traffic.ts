import type { Device, DeviceTrafficItem } from './model'

export type DeviceTrafficSort = 'total' | 'up' | 'down' | 'ratio'
export type DeviceTrafficScope = 'total' | 'wan'

export function resolveDeviceName(device: Pick<Device, 'alias' | 'stock_alias' | 'mesh_name' | 'hostname' | 'vendor' | 'ip' | 'mac'>): string {
  return (
    device.alias ||
    device.stock_alias ||
    device.mesh_name ||
    device.hostname ||
    device.vendor ||
    device.ip ||
    device.mac
  )
}

export function formatDeviceUploadRatio(item: Pick<DeviceTrafficItem, 'rx_bytes' | 'tx_bytes' | 'upload_ratio' | 'upload_ratio_inf'>): string {
  if (item.upload_ratio_inf || (item.rx_bytes === 0 && item.tx_bytes > 0)) return '∞'
  if (item.rx_bytes === 0 && item.tx_bytes === 0) return '—'
  return `${(item.upload_ratio * 100).toFixed(item.upload_ratio >= 1 ? 0 : 1)}%`
}

export function deviceTrafficBytes(item: DeviceTrafficItem, scope: DeviceTrafficScope): { rx: number; tx: number; total: number } {
  if (scope === 'wan') {
    const rx = item.wan_rx_bytes ?? 0
    const tx = item.wan_tx_bytes ?? 0
    return { rx, tx, total: rx + tx }
  }
  return { rx: item.rx_bytes, tx: item.tx_bytes, total: item.total_bytes }
}

export function formatScopeUploadRatio(item: DeviceTrafficItem, scope: DeviceTrafficScope): string {
  if (scope !== 'wan') return formatDeviceUploadRatio(item)
  const rx = item.wan_rx_bytes ?? 0
  const tx = item.wan_tx_bytes ?? 0
  return formatDeviceUploadRatio({
    rx_bytes: rx,
    tx_bytes: tx,
    upload_ratio: rx > 0 ? tx / rx : 0,
    upload_ratio_inf: rx === 0 && tx > 0,
  })
}

export function sortDeviceTrafficItems(items: readonly DeviceTrafficItem[], sortBy: DeviceTrafficSort, scope: DeviceTrafficScope = 'total'): DeviceTrafficItem[] {
  const ratioVal = (x: DeviceTrafficItem) => {
    if (scope !== 'wan') return x.upload_ratio_inf ? Number.POSITIVE_INFINITY : x.upload_ratio
    const { rx, tx } = deviceTrafficBytes(x, 'wan')
    if (rx === 0 && tx > 0) return Number.POSITIVE_INFINITY
    if (rx === 0) return 0
    return tx / rx
  }
  return [...items].sort((a, b) => {
    const ma = deviceTrafficBytes(a, scope)
    const mb = deviceTrafficBytes(b, scope)
    let diff = 0
    if (sortBy === 'up') diff = mb.tx - ma.tx
    else if (sortBy === 'down') diff = mb.rx - ma.rx
    else if (sortBy === 'ratio') {
      const ra = ratioVal(a)
      const rb = ratioVal(b)
      if (ra !== rb) diff = rb > ra ? 1 : -1
      if (!diff) diff = mb.tx - ma.tx
    } else {
      diff = mb.total - ma.total
    }
    if (diff !== 0) return diff
    return a.mac.localeCompare(b.mac)
  })
}

export function trafficSourceLabel(source?: string): string {
  switch (source) {
    case 'wifi':
      return '无线计数'
    case 'port':
      return '网口计数'
    case 'laninfo':
      return '原厂计数'
    case 'mixed':
      return '混合计数'
    default:
      return ''
  }
}
