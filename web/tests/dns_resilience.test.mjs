import assert from 'node:assert/strict'
import test from 'node:test'
import { resolveGuardQuickState } from '../src/model.ts'

test('resolveGuardQuickState surfaces DNS resolution failure instead of green filtering', () => {
  const base = {
    safe_mode: false,
    dns_capture_active: true,
    adblock: {
      enabled: true,
      paused: false,
      pause_remaining_seconds: 0,
      blocked_today: 10,
      allowed_today: 100,
      blocklist_domains: 50000,
      whitelist_domains: 0,
      blacklist_domains: 0,
      block_mode: 'nxdomain',
      anti_dot: false,
      quic_reject: true,
      real_running: true,
      capture_active: true,
    },
  }

  assert.deepEqual(resolveGuardQuickState(base), { label: '过滤中', tone: 'green' })
  assert.deepEqual(
    resolveGuardQuickState({ ...base, adblock: { ...base.adblock, dns_state: 'failed' } }),
    { label: '解析异常', tone: 'red' },
  )
})
