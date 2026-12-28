import assert from 'node:assert/strict'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'

async function loadModule(relPath) {
  const entry = fileURLToPath(new URL(relPath, import.meta.url))
  const stubPlugin = {
    name: 'stub-i18n-preact',
    setup(build) {
      build.onResolve({ filter: /^(preact\/hooks|\.\/i18n)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, (args) => {
        if (args.path === './i18n') {
          return {
            contents: `export const t = { timedOut: '请求超时', invalid: '返回格式异常', disconnected: '连接已断开', errors: { unauthorized: '登录状态已失效', insufficient_space: '可用闪存空间不足' } }`,
            loader: 'js',
          }
        }
        return {
          contents: `export const useCallback = (fn) => fn, useEffect = () => {}, useRef = (v) => ({ current: v }), useState = (v) => [v, () => {}]`,
          loader: 'js',
        }
      })
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    plugins: [stubPlugin],
  })
  const code = built.outputFiles[0].text
  return import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`)
}

const apiModPromise = loadModule('../src/api.ts')
const diagModPromise = loadModule('../src/diagnostics-summary.ts')

test('formatApiError appends concise machine code and HTTP status without duplication', async () => {
  const { ApiError, formatApiError } = await apiModPromise

  assert.equal(
    formatApiError(new ApiError('insufficient_space', '可用闪存空间不足', 0, 409)),
    '可用闪存空间不足 [insufficient_space · HTTP 409]',
  )
  assert.equal(
    formatApiError(new ApiError('HTTP 502', 'HTTP 502', 0, 502)),
    'HTTP 502',
  )
  assert.equal(
    formatApiError(new ApiError('custom_code', 'custom_code', 0, 400)),
    'custom_code [HTTP 400]',
  )
  assert.equal(
    formatApiError(new ApiError('plugins: gate space: 空间不足', 'plugins: gate space: 空间不足', 0, 409)),
    'plugins: gate space: 空间不足 [HTTP 409]',
  )
  assert.equal(
    formatApiError(new ApiError('io', 'connection failed', 0, 502)),
    'connection failed [io · HTTP 502]',
  )
  assert.equal(formatApiError(new Error('请求超时')), '请求超时')
  assert.equal(formatApiError({ weird: true }), '请求失败')
})

test('redactDiagnosticText strips IPs, MACs, URL credentials, tokens, and secrets', async () => {
  const { redactDiagnosticText } = await diagModPromise
  const raw =
    '[10:05:01] dial https://user:topsecret@192.168.5.1/api {"access_token":"tok_json_\\"escaped_99\\""} Cookie: a=; sid=secret_cookie_2 token=abc123456 Bearer secret_bearer_tok AA:BB:CC:DD:EE:FF [2001:db8::21] ::1\npassword=my_wifi_pwd ssid=Lab-Net host=nas.lan'
  const clean = redactDiagnosticText(raw, 400)
  for (const forbidden of [
    'topsecret',
    '192.168.5.1',
    'tok_json_',
    'escaped_99',
    'secret_cookie_2',
    'abc123456',
    'secret_bearer_tok',
    'AA:BB:CC:DD:EE:FF',
    '2001:db8::21',
    '::1',
    'my_wifi_pwd',
    'Lab-Net',
    'nas.lan',
  ]) {
    assert.equal(clean.includes(forbidden), false, `should redact ${forbidden}, got: ${clean}`)
  }
  assert.ok(clean.includes('[10:05:01]'), `timestamps must not be redacted as IPv6: ${clean}`)
  assert.equal(clean.includes('\n'), false)
  assert.ok(clean.includes('<ip-1>'))
  assert.ok(clean.includes('<mac>'))
  assert.ok(clean.includes('<ipv6>'))

  const rel = redactDiagnosticText('dial 192.168.1.50 -> br0 192.168.5.1 listen 192.168.5.1:22,127.0.0.1:22,0.0.0.0:22', 200)
  assert.equal(rel, 'dial <ip-1> -> br0 <ip-2> listen <ip-2>:22,<loopback>:22,<any>:22')
})

test('formatRouterDiagnosticSummary formats complete status and redacts leaked sensitive values', async () => {
  const { formatRouterDiagnosticSummary } = await diagModPromise
  const summary = formatRouterDiagnosticSummary({
    status: {
      mode: 'bypass',
      version: '2.3.6',
      build: '2.3.6+abc1234',
      model: 'BE7200 Pro+',
      kernel: 'Linux 5.4.213',
      safe_mode: false,
      uptime_seconds: 90061,
      time: '2026-12-28T01:00:00Z',
      ipv6_stock_direct: true,
      dns_capture_active: true,
      recovery: { state: 'healthy', crashes_in_120s: 0, safe_mode: false },
      wan: {
        iface: 'ppp0',
        rx_bps: 0,
        tx_bps: 0,
        rx_bytes_total: 0,
        tx_bytes_total: 0,
        daily_rx_bytes: 0,
        daily_tx_bytes: 0,
        upload_download_ratio: 0,
        pcdn_alert: false,
        pcdn_window_minutes: 0,
        pcdn_ratio_threshold: 0,
        pcdn_min_upload_mib: 0,
        conntrack_entries: 420,
      },
      adblock: {
        enabled: true,
        paused: false,
        smart_running: false,
        real_running: true,
        capture_active: true,
        pause_remaining_seconds: 0,
        blocked_today: 12,
        allowed_today: 100,
        blocklist_domains: 32000,
        whitelist_domains: 0,
        blacklist_domains: 0,
        block_mode: 'null',
        anti_dot: true,
        quic_reject: false,
        last_error: '',
      },
      clock: {
        time: '2026-12-28T01:00:00Z',
        build_epoch: '2026-12-27T00:00:00Z',
        clamped: false,
        sntp_ok: true,
        suspect: false,
      },
      devices: { online: 8, total: 15, unknown: 0 },
      mesh: { enabled: true, online_count: 2, total_count: 2 },
      plugins: {
        installed: 3,
        running: 2,
        memory_cap_mb: 128,
        memory_used_mb: 34,
        active_hooks: [{ id: 'adguard', name: 'AdGuard', dns: true, devices: ['192.168.5.10'] }],
      },
      storage: {
        plugin_free_bytes: 18 * 1024 * 1024,
        plugin_floor_bytes: 2.5 * 1024 * 1024,
        plugin_total_bytes: 32 * 1024 * 1024,
        runtime_free_bytes: 200 * 1024 * 1024,
      },
      hardware: {
        board_type: 'SR7410',
        cpu_cores: 4,
        ram_mb: 1024,
        tier: 'pro',
        conntrack_max: 65536,
        ffe_max_flows: 65536,
        wifi_vendor: 'qca',
        has_mlo: true,
        usb: { present: true, connected_devices: 0 },
        capabilities: [],
        limits: {
          core_memory_limit_mb: 128,
          go_memory_limit_mb: 64,
          plugin_memory_cap_mb: 128,
          dns_cache_ceiling: 2048,
          dns_cache_max_bytes: 1024,
          max_snapshots: 5,
          max_snapshots_bytes: 1024,
        },
      },
      alerts: [
        { id: 'a0', time: '2026-12-28T00:00:00Z', code: 'old_alert_0', level: 'info', message: 'old' },
        { id: 'a1', time: '2026-12-28T00:10:00Z', code: 'old_alert_1', level: 'info', message: 'old' },
        { id: 'a2', time: '2026-12-28T00:20:00Z', code: 'new_alert_2', level: 'warn', message: 'ssid=Lab-Test host=nas.lan access_token=DEMO42' },
        { id: 'a3', time: '2026-12-28T00:30:00Z', code: 'new_alert_3', level: 'warn', message: 'client 192.168.5.88 AA:BB:CC:11:22:33 failed' },
        { id: 'a4', time: '2026-12-28T00:40:00Z', code: 'new_alert_4', level: 'warn', message: 'msg4' },
        { id: 'a5', time: '2026-12-28T00:50:00Z', code: 'new_alert_5', level: 'warn', message: 'msg5' },
        { id: 'a6', time: '2026-12-28T00:55:00Z', code: 'dns_timeout', level: 'warn', message: 'snapshot=PrivateBackup' },
      ],
    },
    sample: {
      time: '2026-12-28T01:00:00Z',
      rx_bps: 1000,
      tx_bps: 500,
      mem_total_bytes: 1024 * 1024 * 1024,
      mem_available_bytes: 512 * 1024 * 1024,
      cpu_percent: 12.5,
      conntrack_entries: 420,
    },
    report: {
      checked_at: '2026-12-28T01:00:00Z',
      overall: 'warn',
      duration_ms: 820,
      checks: [
        { id: 'dns', label: '本地 DNS', status: 'ok', summary: '正常' },
        { id: 'ipv6', label: 'IPv6 出口', status: 'warn', summary: '出口 2409:8a00::1 探测超时' },
      ],
    },
  })

  assert.ok(summary.includes('### ZTEPlus 路由器脱敏诊断摘要'))
  assert.ok(summary.includes('v2.3.6（2.3.6+abc1234）'))
  assert.ok(summary.includes('BE7200 Pro+（SR7410）'))
  assert.ok(summary.includes('1天1小时1分'))
  assert.ok(summary.includes('WAN 状态未知（ppp0）'))
  assert.ok(summary.includes('广告过滤：过滤中（32000 条）'))
  assert.equal(summary.includes('异常/未运行'), false)
  assert.ok(summary.includes('Mesh 节点在线 2/2'))
  assert.ok(summary.includes('adguard(DNS)'))
  assert.ok(summary.includes('[warn] dns_timeout'))
  assert.equal(summary.includes('old_alert_0'), false, 'should take newest 5 alerts')
  assert.ok(summary.includes('[warn] IPv6 出口'))
  assert.ok(summary.includes('人工复核'))
  for (const secret of [
    '192.168.5.10',
    '192.168.5.88',
    'AA:BB:CC:11:22:33',
    '2409:8a00::1',
    'Lab-Test',
    'nas.lan',
    'DEMO42',
    'PrivateBackup',
  ]) {
    assert.equal(summary.includes(secret), false, `summary leaked ${secret}:\n${summary}`)
  }
})

test('formatRouterDiagnosticSummary includes currentError, abnormal modules, recent API errors and relational IPs', async () => {
  const { formatRouterDiagnosticSummary, formatStandaloneErrorSummary } = await diagModPromise
  const summary = formatRouterDiagnosticSummary({
    currentError: '应用流控失败：iptables -t mangle (192.168.1.50 -> 192.168.5.1) [qos_apply_failed · HTTP 500]',
    recentErrors: [
      {
        time: '2026-12-28T15:30:01.000Z',
        method: 'POST',
        path: '/rpkg-ui/smart-qos/api/apply',
        status: 500,
        code: 'qos_apply_failed',
        message: 'dial 192.168.1.50 failed token=secret999',
      },
    ],
    status: {
      mode: 'bypass',
      version: '2.3.8',
      model: 'BE7200 Pro+',
      kernel: 'Linux 5.4.213',
      safe_mode: false,
      uptime_seconds: 120,
      time: '2026-12-28T15:30:01Z',
      ipv6_stock_direct: true,
      dns_capture_active: true,
      core: { running: false, state: 'error', last_error: 'bind 192.168.5.1:1053 failed' },
      stewards: [
        { id: 'sec-guard', name: '安全护盾', enabled: true, state: 'inactive', summary: 'iptables 引擎校验失败' },
        { id: 'net-monitor', name: '流量监控', enabled: true, state: 'active', summary: '正常' },
      ],
      recovery: { state: 'bypass', crashes_in_120s: 0, safe_mode: false },
      wan: {
        iface: 'nbif0',
        rx_bps: 0,
        tx_bps: 0,
        rx_bytes_total: 0,
        tx_bytes_total: 0,
        daily_rx_bytes: 0,
        daily_tx_bytes: 0,
        upload_download_ratio: 0,
        pcdn_alert: false,
        pcdn_window_minutes: 0,
        pcdn_ratio_threshold: 0,
        pcdn_min_upload_mib: 0,
        conntrack_entries: 100,
      },
      devices: { online: 3, total: 5, unknown: 0 },
      plugins: { installed: 1, running: 1, memory_cap_mb: 128, memory_used_mb: 10 },
      storage: {
        plugin_free_bytes: 20 * 1024 * 1024,
        plugin_floor_bytes: 2.5 * 1024 * 1024,
        plugin_total_bytes: 32 * 1024 * 1024,
        runtime_free_bytes: 100 * 1024 * 1024,
      },
    },
  })

  assert.ok(summary.includes('- **当前报错**：应用流控失败：iptables -t mangle (<ip-1> -> <ip-2>)'))
  assert.ok(summary.includes('- **异常模块**：'))
  assert.ok(summary.includes('core(error): bind <ip-2>:1053 failed'))
  assert.ok(summary.includes('sec-guard[inactive]：iptables 引擎校验失败'))
  assert.equal(summary.includes('net-monitor'), false, 'healthy stewards should not clutter abnormal section')
  assert.ok(summary.includes('- **最近接口报错**：'))
  assert.ok(summary.includes('[15:30:01] POST /rpkg-ui/smart-qos/api/apply [qos_apply_failed · HTTP 500]：dial <ip-1> failed token=<redacted>'))
  for (const leak of ['192.168.1.50', '192.168.5.1', 'secret999']) {
    assert.equal(summary.includes(leak), false, `leaked ${leak}`)
  }

  const standalone = formatStandaloneErrorSummary('登录失败 127.0.0.1 vs 192.168.5.1')
  assert.ok(standalone.includes('<loopback> vs <ip-1>'))
  assert.equal(standalone.includes('192.168.5.1'), false)
})

test('api tracks last 3 failures, strips query strings, skips /auth/state 401, and clears on logout', async () => {
  const { api, clearRecentApiFailures, getRecentApiFailures, setSession } = await apiModPromise
  clearRecentApiFailures()
  const origFetch = globalThis.fetch
  const origWindow = globalThis.window
  const dispatched = []
  globalThis.window = {
    setTimeout: globalThis.setTimeout,
    clearTimeout: globalThis.clearTimeout,
    dispatchEvent: (ev) => dispatched.push(ev),
  }
  try {
    setSession('tok-1')
    globalThis.fetch = async (url) => ({
      ok: false,
      status: String(url).includes('/auth/state') ? 401 : 500,
      headers: { get: () => null },
      text: async () => JSON.stringify({ code: 'err_req', message: 'boom' }),
    })
    await assert.rejects(() => api('/auth/state'))
    assert.equal(getRecentApiFailures().length, 0, '/auth/state 401 must not pollute recent errors')

    for (const p of ['/one?token=secret1', '/two', '/devices/AA%3ABB%3ACC%3A11%3A22%3A33?x=1', '/four?k=v']) {
      await assert.rejects(() => api(p, 'POST'))
    }
    const list = getRecentApiFailures()
    assert.equal(list.length, 3)
    assert.deepEqual(
      list.map((x) => x.path),
      ['/two', '/devices/<mac>', '/four'],
    )
    assert.equal(JSON.stringify(list).includes('secret1'), false)
    assert.equal(JSON.stringify(list).includes('AA%3ABB'), false)
    assert.equal(JSON.stringify(list).includes('k=v'), false)

    const { redactDiagnosticText, formatStandaloneErrorSummary } = await diagModPromise
    const red = redactDiagnosticText('PATCH /api/v1/devices/aa%3Abb%3Acc%3A11%3A22%3A33 Authorization: Basic YTpB Digest username="u", response="deadbeef"')
    for (const leak of ['aa%3Abb', 'YTpB', 'deadbeef']) {
      assert.equal(red.includes(leak), false, `leaked ${leak} in ${red}`)
    }
    assert.ok(red.includes('<mac>'))
    const standaloneRawCode = formatStandaloneErrorSummary('boom', [
      {
        time: '2026-12-28T15:30:01.000Z',
        method: 'POST',
        path: '/api/v1/test',
        status: 500,
        code: '192.168.5.9 Bearer YTpB',
        message: 'failed',
      },
    ])
    assert.equal(standaloneRawCode.includes('192.168.5.9'), false)
    assert.equal(standaloneRawCode.includes('YTpB'), false)

    setSession('')
    assert.equal(getRecentApiFailures().length, 0, 'logout must clear recent failures')
  } finally {
    globalThis.fetch = origFetch
    globalThis.window = origWindow
    clearRecentApiFailures()
  }
})
