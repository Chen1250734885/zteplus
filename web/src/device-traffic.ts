import type { Device, DeviceTrafficItem } from './model'

export type DeviceTrafficSort = 'total' | 'up' | 'down' | 'ratio'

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

export function sortDeviceTrafficItems(items: readonly DeviceTrafficItem[], sortBy: DeviceTrafficSort): DeviceTrafficItem[] {
  const ratioVal = (x: DeviceTrafficItem) => (x.upload_ratio_inf ? Number.POSITIVE_INFINITY : x.upload_ratio)
  return [...items].sort((a, b) => {
    let diff = 0
    if (sortBy === 'up') diff = b.tx_bytes - a.tx_bytes
    else if (sortBy === 'down') diff = b.rx_bytes - a.rx_bytes
    else if (sortBy === 'ratio') {
      const ra = ratioVal(a)
      const rb = ratioVal(b)
      if (ra !== rb) diff = rb > ra ? 1 : -1
      if (!diff) diff = b.tx_bytes - a.tx_bytes
    } else {
      diff = b.total_bytes - a.total_bytes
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
