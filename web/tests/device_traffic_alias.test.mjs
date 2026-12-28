import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  formatDeviceUploadRatio,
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
