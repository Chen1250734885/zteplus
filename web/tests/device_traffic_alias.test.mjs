import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  deviceTrafficBytes,
  formatDeviceUploadRatio,
  formatScopeUploadRatio,
  resolveDeviceName,
  sortDeviceTrafficItems,
  trafficSourceLabel,
} from '../src/device-traffic.ts'

test('resolveDeviceName prefers local alias, then stock alias, then mesh/hostname/vendor/ip/mac', () => {
  assert.equal(
    resolveDeviceName({
      mac: '02:11:22:33:44:01',
      ip: '192.168.5.11',
      vendor: 'Apple',
      hostname: 'iPhone-15',
      mesh_name: 'Mesh-1',
      stock_alias: '原厂备注名',
      alias: '本地备注名',
    }),
    '本地备注名',
  )
  assert.equal(
    resolveDeviceName({
      mac: '02:11:22:33:44:01',
      ip: '192.168.5.11',
      vendor: 'Xiaomi',
      hostname: 'MiTV-65',
      stock_alias: '客厅电视',
      alias: '',
    }),
    '客厅电视',
  )
  assert.equal(
    resolveDeviceName({
      mac: '02:11:22:33:44:01',
      ip: '192.168.5.11',
      hostname: 'MiTV-65',
    }),
    'MiTV-65',
  )
  assert.equal(resolveDeviceName({ mac: '02:11:22:33:44:01' }), '02:11:22:33:44:01')
})

test('formatDeviceUploadRatio handles zero, infinite, and normal ratios', () => {
  assert.equal(formatDeviceUploadRatio({ rx_bytes: 0, tx_bytes: 0, upload_ratio: 0 }), '—')
  assert.equal(formatDeviceUploadRatio({ rx_bytes: 0, tx_bytes: 2048, upload_ratio: 0, upload_ratio_inf: true }), '∞')
  assert.equal(formatDeviceUploadRatio({ rx_bytes: 1000, tx_bytes: 250, upload_ratio: 0.25 }), '25.0%')
  assert.equal(formatDeviceUploadRatio({ rx_bytes: 1000, tx_bytes: 1800, upload_ratio: 1.8 }), '180%')
})

test('sortDeviceTrafficItems sorts cleanly by up, down, total, and ratio', () => {
  const items = [
    { mac: '02:00:00:00:00:02', name: 'TV', online: true, rx_bytes: 5000, tx_bytes: 200, total_bytes: 5200, upload_ratio: 0.04, days_active: 3 },
    { mac: '02:00:00:00:00:01', name: 'NAS', online: true, rx_bytes: 1000, tx_bytes: 3000, total_bytes: 4000, upload_ratio: 3.0, days_active: 5 },
    { mac: '02:00:00:00:00:03', name: 'Cam', online: true, rx_bytes: 0, tx_bytes: 500, total_bytes: 500, upload_ratio: 0, upload_ratio_inf: true, days_active: 2 },
  ]
  assert.deepEqual(sortDeviceTrafficItems(items, 'up').map((x) => x.name), ['NAS', 'Cam', 'TV'])
  assert.deepEqual(sortDeviceTrafficItems(items, 'down').map((x) => x.name), ['TV', 'NAS', 'Cam'])
  assert.deepEqual(sortDeviceTrafficItems(items, 'total').map((x) => x.name), ['TV', 'NAS', 'Cam'])
  assert.deepEqual(sortDeviceTrafficItems(items, 'ratio').map((x) => x.name), ['Cam', 'NAS', 'TV'])
})

test('trafficSourceLabel maps counter sources cleanly', () => {
  assert.equal(trafficSourceLabel('wifi'), '无线计数')
  assert.equal(trafficSourceLabel('port'), '网口计数')
  assert.equal(trafficSourceLabel('laninfo'), '原厂计数')
  assert.equal(trafficSourceLabel('mixed'), '混合计数')
  assert.equal(trafficSourceLabel(''), '')
})

test('devices and traffic views wire stock alias sync and per-MAC export endpoints', () => {
  const devicesSrc = readFileSync(new URL('../src/devices.tsx', import.meta.url), 'utf8')
  const trafficSrc = readFileSync(new URL('../src/traffic.tsx', import.meta.url), 'utf8')
  assert.match(devicesSrc, /\/devices\/sync-stock-aliases/)
  assert.match(devicesSrc, /sync_stock/)
  assert.match(devicesSrc, /同步原厂备注/)
  assert.match(trafficSrc, /\/traffic\/devices\?days=/)
  assert.match(trafficSrc, /\/traffic\/devices\/export\?days=/)
  assert.match(trafficSrc, /export_overdue/)
})

test('WAN scope reads wan_rx_bytes/wan_tx_bytes and formats its own ratio', () => {
  const item = {
    mac: '02:00:00:00:00:01',
    name: 'NAS',
    online: true,
    rx_bytes: 5000,
    tx_bytes: 1000,
    total_bytes: 6000,
    upload_ratio: 0.2,
    wan_rx_bytes: 800,
    wan_tx_bytes: 400,
    days_active: 1,
  }
  assert.deepEqual(deviceTrafficBytes(item, 'total'), { rx: 5000, tx: 1000, total: 6000 })
  assert.deepEqual(deviceTrafficBytes(item, 'wan'), { rx: 800, tx: 400, total: 1200 })
  assert.equal(formatScopeUploadRatio(item, 'total'), '20.0%')
  assert.equal(formatScopeUploadRatio(item, 'wan'), '50.0%')
  assert.equal(formatScopeUploadRatio({ ...item, wan_rx_bytes: 0, wan_tx_bytes: 0 }, 'wan'), '—')
  assert.equal(formatScopeUploadRatio({ ...item, wan_rx_bytes: 0, wan_tx_bytes: 500 }, 'wan'), '∞')
  assert.equal(formatScopeUploadRatio({ ...item, wan_rx_bytes: undefined, wan_tx_bytes: undefined }, 'wan'), '—')
})

test('sortDeviceTrafficItems switches to WAN bytes when scope=wan', () => {
  const items = [
    { mac: '02:00:00:00:00:01', name: 'NAS', online: true, rx_bytes: 1000, tx_bytes: 3000, total_bytes: 4000, upload_ratio: 3.0, wan_rx_bytes: 100, wan_tx_bytes: 100, days_active: 1 },
    { mac: '02:00:00:00:00:02', name: 'TV', online: true, rx_bytes: 5000, tx_bytes: 200, total_bytes: 5200, upload_ratio: 0.04, wan_rx_bytes: 4000, wan_tx_bytes: 900, days_active: 1 },
    { mac: '02:00:00:00:00:03', name: 'Cam', online: true, rx_bytes: 0, tx_bytes: 500, total_bytes: 500, upload_ratio: 0, upload_ratio_inf: true, days_active: 1 },
  ]
  assert.deepEqual(sortDeviceTrafficItems(items, 'up', 'wan').map((x) => x.name), ['TV', 'NAS', 'Cam'])
  assert.deepEqual(sortDeviceTrafficItems(items, 'down', 'wan').map((x) => x.name), ['TV', 'NAS', 'Cam'])
  assert.deepEqual(sortDeviceTrafficItems(items, 'total', 'wan').map((x) => x.name), ['TV', 'NAS', 'Cam'])
  assert.deepEqual(sortDeviceTrafficItems(items, 'up').map((x) => x.name), ['NAS', 'Cam', 'TV'])
})

test('device traffic card wires the WAN breakdown toggle and both scope descriptions', () => {
  const trafficSrc = readFileSync(new URL('../src/traffic.tsx', import.meta.url), 'utf8')
  const i18nSrc = readFileSync(new URL('../src/i18n.ts', import.meta.url), 'utf8')
  assert.match(trafficSrc, /\/traffic\/wan-breakdown/)
  assert.match(trafficSrc, /外网流量拆分/)
  assert.match(trafficSrc, /外网口径/)
  assert.match(trafficSrc, /外网下载/)
  assert.match(trafficSrc, /nf_conntrack/)
  assert.match(trafficSrc, /内网流量 ≈ 设备总量 − 外网/)
  assert.match(i18nSrc, /外网与内网流量拆分见「流量监控 → 按设备累计流量」/)
})
