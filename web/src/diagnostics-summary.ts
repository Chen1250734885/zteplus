import type { RecentApiFailure } from './api'
import { resolveGuardQuickState, type HardwareProfile, type Sample, type Status } from './model'
import { networkRows, type NetworkSummary } from './network-summary'

export interface DiagnosticDoctorCheck {
  id: string
  label: string
  status: 'ok' | 'warn' | 'fail'
  summary: string
  detail?: string
  suggestion?: string
  latency_ms?: number
}

export interface DiagnosticDoctorReport {
  checked_at: string
  overall: 'ok' | 'warn' | 'fail'
  duration_ms: number
  checks: DiagnosticDoctorCheck[]
}

export interface RouterDiagSummaryInput {
  status: Status
  hardware?: HardwareProfile
  sample?: Sample
  report?: DiagnosticDoctorReport
  network?: NetworkSummary
  currentError?: string
  recentErrors?: RecentApiFailure[]
}

export interface DiagnosticIPRedactor {
  seen: Map<string, string>
}

export function createDiagnosticIPRedactor(): DiagnosticIPRedactor {
  return { seen: new Map() }
}

function aliasIPv4(ip: string, state: DiagnosticIPRedactor): string {
  if (ip === '127.0.0.1') return '<loopback>'
  if (ip === '0.0.0.0') return '<any>'
  let tag = state.seen.get(ip)
  if (!tag) {
    tag = `<ip-${state.seen.size + 1}>`
    state.seen.set(ip, tag)
  }
  return tag
}

const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g
const MAC_RE = /\b(?:[0-9a-fA-F]{2}(?:[:-]|%3[aA])){5}[0-9a-fA-F]{2}\b/g
const IPV6_RE = /\[?(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\]?(?:\/\d{1,3})?/g
const URL_CRED_RE = /(\b[a-z][a-z0-9+.-]*:\/\/)[^\s/@]+@/gi
const AUTH_HDR_RE =
  /\b(authorization)\s*:\s*(?:(?:Bearer|Basic|Token)\s+[^\s,;)\]|]+|Digest\s+(?:[a-zA-Z0-9_.-]+\s*=\s*(?:"(?:\\.|[^"\\])*"|[^,\s;|]+)(?:\s*,\s*)?)+|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)\]|]+)/gi
const DIGEST_RE = /\b(Digest)\s+(?:[a-zA-Z0-9_.-]+\s*=\s*(?:"(?:\\.|[^"\\])*"|[^,\s;|]+)(?:\s*,\s*)?)+/gi
const BEARER_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi
const JSON_SECRET_RE =
  /("(?:password|passwd|pwd|pass|token|access_token|refresh_token|secret|api[_-]?key|wpa[_-]?key|cookie|authorization|session[_-]?id|ssid|host|hostname)"\s*:\s*)"(?:\\.|[^"\\])*"/gi
const COOKIE_HDR_RE = /\b(cookie|set-cookie)\s*:\s*(?:[a-zA-Z0-9_.-]+=(?:"(?:\\.|[^"\\])*"|[^;\s,]*)(?:\s*;\s*)?)+/gi
const SECRET_KV_RE =
  /\b(password|passwd|pwd|pass|token|access_token|refresh_token|secret|api[_-]?key|wpa[_-]?key|pppoe[_-]?(?:user|pass|pwd)|cookie|authorization|session[_-]?id|ssid|host|hostname)\s*([=:])\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;]+)/gi
const SAFE_IFACE_RE = /^[a-zA-Z0-9_.:-]{1,20}$/
const ABNORMAL_STEWARD_STATES = new Set(['inactive', 'stale', 'error', 'failed', 'degraded', 'conflict'])

export function redactDiagnosticText(
  input?: string,
  maxLen = 160,
  ipState: DiagnosticIPRedactor = createDiagnosticIPRedactor(),
): string {
  if (!input) return ''
  let text = String(input).replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim()
  if (!text) return ''
  text = text
    .replace(URL_CRED_RE, '$1<redacted>@')
    .replace(AUTH_HDR_RE, '$1: <redacted>')
    .replace(DIGEST_RE, '$1 <redacted>')
    .replace(BEARER_RE, '$1 <redacted>')
    .replace(COOKIE_HDR_RE, '$1: <redacted>')
    .replace(JSON_SECRET_RE, '$1"<redacted>"')
    .replace(SECRET_KV_RE, '$1$2<redacted>')
    .replace(MAC_RE, '<mac>')
    .replace(IPV4_RE, (ip) => aliasIPv4(ip, ipState))
    .replace(IPV6_RE, (m) => (m.includes('::') || m.split(':').length >= 4 ? '<ipv6>' : m))
  if (maxLen > 0 && text.length > maxLen) {
    return `${text.slice(0, maxLen - 1)}…`
  }
  return text
}

function formatRecentErrorLine(item: RecentApiFailure, ipState: DiagnosticIPRedactor): string {
  const stamp = item.time ? item.time.slice(11, 19) : ''
  const safeCode = item.code ? redactDiagnosticText(item.code, 48, ipState) : ''
  const tags = [safeCode, item.status >= 400 ? `HTTP ${item.status}` : ''].filter(Boolean).join(' · ')
  const head = `${stamp ? `[${stamp}] ` : ''}${item.method} ${redactDiagnosticText(item.path, 64, ipState)}`
  const detail = redactDiagnosticText(item.message, 140, ipState)
  return `${head}${tags ? ` [${tags}]` : ''}${detail ? `：${detail}` : ''}`
}

export function formatStandaloneErrorSummary(error: string, recentErrors?: RecentApiFailure[]): string {
  const ipState = createDiagnosticIPRedactor()
  const lines = ['### ZTEPlus 面板报错脱敏摘要']
  lines.push(`- **当前报错**：${redactDiagnosticText(error, 260, ipState) || '未知错误'}`)
  if (recentErrors?.length) {
    lines.push('- **最近接口报错**：')
    for (const item of recentErrors.slice(-3)) {
      lines.push(`  - ${formatRecentErrorLine(item, ipState)}`)
    }
  }
  lines.push('> 已自动剔除常见敏感字段（保留 `<ip-1>`/`<ip-2>`/`<loopback>` 关系代号），公开发送前仍建议人工复核。')
  return lines.join('\n')
}

function fmtBytes(value?: number): string {
  if (value == null || value < 0 || !Number.isFinite(value)) return '—'
  const power = value ? Math.min(4, Math.floor(Math.log(value) / Math.log(1024))) : 0
  return `${Number((value / 1024 ** power).toFixed(2))} ${['B', 'KiB', 'MiB', 'GiB', 'TiB'][power]}`
}

function fmtUptime(seconds?: number): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return '—'
  const s = Math.floor(seconds)
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  const parts: string[] = []
  if (d > 0) parts.push(`${d}天`)
  if (h > 0 || d > 0) parts.push(`${h}小时`)
  parts.push(`${m}分`)
  return parts.join('')
}

function cleanVersion(status: Status): string {
  const short = status.build?.match(/^\d+\.\d+\.\d+[^+]*/)?.[0] || status.version || '未知'
  const ver = short.startsWith('v') ? short : `v${short}`
  const build = (status.build || '').trim()
  if (build && build !== short && build !== status.version) {
    return `${ver}（${redactDiagnosticText(build, 48)}）`
  }
  return ver
}

function safeIfaceName(iface?: string): string {
  const s = (iface || '').trim()
  return s && SAFE_IFACE_RE.test(s) ? s : ''
}

export function formatRouterDiagnosticSummary({
  status,
  hardware,
  sample,
  report,
  network,
  currentError,
  recentErrors,
}: RouterDiagSummaryInput): string {
  const ipState = createDiagnosticIPRedactor()
  const redact = (raw?: string, maxLen = 160) => redactDiagnosticText(raw, maxLen, ipState)
  const lines: string[] = ['### ZTEPlus 路由器脱敏诊断摘要']

  if (currentError) {
    lines.push(`- **当前报错**：${redact(currentError, 260)}`)
  }

  lines.push(`- **版本**：${cleanVersion(status)}`)

  const model = redact((status.model || '未知机型').replace(' (dev-mock)', ''), 64)
  const hw = hardware ?? status.hardware
  const modelParts = [model]
  if (hw?.board_type) {
    const board = redact(hw.board_type, 32)
    if (board && !model.includes(board)) modelParts[0] = `${model}（${board}）`
  }
  if (hw?.tier) modelParts.push(`档位 ${hw.tier}`)
  if (hw?.cpu_cores && hw?.ram_mb) modelParts.push(`${hw.cpu_cores}C / ${hw.ram_mb} MiB RAM`)
  lines.push(`- **设备**：${modelParts.join(' · ')}`)

  const runParts = [`已运行 ${fmtUptime(status.uptime_seconds)}`, `安全模式：${status.safe_mode ? '是' : '否'}`]
  if (status.update_pending) runParts.push('待确认更新：是')
  if (status.kernel) runParts.push(`内核 ${redact(status.kernel, 48)}`)
  lines.push(`- **运行**：${runParts.join(' · ')}`)

  const storage = status.storage
  const resParts = [
    `/Plugin 剩余 ${fmtBytes(storage?.plugin_free_bytes)} / ${fmtBytes(storage?.plugin_total_bytes)}（底线 ${fmtBytes(storage?.plugin_floor_bytes)}）`,
    `/tmp 可用 ${fmtBytes(storage?.runtime_free_bytes)}`,
  ]
  if (sample && Number.isFinite(sample.mem_available_bytes) && Number.isFinite(sample.mem_total_bytes)) {
    resParts.push(
      `内存可用 ${fmtBytes(sample.mem_available_bytes)} / ${fmtBytes(sample.mem_total_bytes)}`,
      `CPU ${Number.isFinite(sample.cpu_percent) ? sample.cpu_percent.toFixed(1) : '—'}%`,
      `连接追踪 ${Number.isFinite(sample.conntrack_entries) ? sample.conntrack_entries : '—'}`,
    )
  } else if (status.wan && Number.isFinite(status.wan.conntrack_entries)) {
    resParts.push(`连接追踪 ${status.wan.conntrack_entries}`)
  }
  lines.push(`- **资源**：${resParts.join(' · ')}`)

  const wan = status.wan
  const wanIface = safeIfaceName(wan?.iface)
  const hasWANIfaces = Boolean(wan?.interfaces?.length)
  const wanUp = hasWANIfaces ? wan!.interfaces!.some((w) => w.up) : undefined
  const wanLabel = wan?.dual_wan?.enabled
    ? `双 WAN（${redactDiagnosticText(wan.dual_wan.mode || 'enabled', 24)}，${wanUp === true ? '在线' : wanUp === false ? '离线' : '状态未知'}）`
    : wanUp !== undefined
      ? `${wanUp ? '在线' : '离线'}${wanIface ? `（${wanIface}）` : ''}`
      : `状态未知${wanIface ? `（${wanIface}）` : ''}`
  const ad = status.adblock
  const guardLabel = ad ? resolveGuardQuickState(status).label : '未知'
  const adState =
    ad?.enabled && ad.blocklist_domains > 0 ? `${guardLabel}（${ad.blocklist_domains} 条）` : guardLabel
  const netParts = [
    `WAN ${wanLabel}`,
    `DNS 接管：${status.dns_capture_active ? '已激活' : '未激活'}`,
    `广告过滤：${adState}`,
    `IPv6 直连：${status.ipv6_stock_direct ? '是' : '否'}`,
  ]
  if (ad?.last_error) netParts.push(`过滤异常：${redact(ad.last_error, 80)}`)
  lines.push(`- **网络**：${netParts.join(' · ')}`)

  const rec = status.recovery
  const recLabel = rec
    ? `${redact(rec.state || 'unknown', 32)}${rec.crashes_in_120s > 0 ? `（120s 内崩溃 ${rec.crashes_in_120s} 次）` : ''}`
    : '未知'
  const clk = status.clock
  const clkLabel = !clk
    ? '未知'
    : clk.suspect
      ? '疑似偏移'
      : clk.clamped && !clk.sntp_ok
        ? '未同步'
        : '正常'
  const clkErr = clk?.error ? `（${redact(clk.error, 60)}）` : ''
  lines.push(`- **恢复与时钟**：恢复状态 ${recLabel} · 时钟 ${clkLabel}${clkErr}`)

  const abnormalModules: string[] = []
  if (status.core?.last_error) {
    abnormalModules.push(`core(${redact(status.core.state || 'error', 20)}): ${redact(status.core.last_error, 120)}`)
  }
  for (const s of status.stewards ?? []) {
    if (s.enabled && ABNORMAL_STEWARD_STATES.has(s.state)) {
      const detail = s.summary ? `：${redact(s.summary, 100)}` : ''
      abnormalModules.push(`${redact(s.id, 32)}[${redact(s.state, 20)}]${detail}`)
    }
  }
  if (abnormalModules.length) {
    lines.push('- **异常模块**：')
    for (const m of abnormalModules.slice(0, 6)) {
      lines.push(`  - ${m}`)
    }
  }

  if (recentErrors?.length) {
    lines.push('- **最近接口报错**：')
    for (const item of recentErrors.slice(-3)) {
      lines.push(`  - ${formatRecentErrorLine(item, ipState)}`)
    }
  }

  const dev = status.devices
  const plugs = status.plugins
  const ecoParts = [`终端 在线 ${dev?.online ?? 0} / 共 ${dev?.total ?? 0}`]
  if (status.mesh?.enabled) {
    ecoParts.push(`Mesh 节点在线 ${status.mesh.online_count}/${status.mesh.total_count}`)
  }
  ecoParts.push(
    `插件 已装 ${plugs?.installed ?? 0} / 运行 ${plugs?.running ?? 0}（内存 ${plugs?.memory_used_mb ?? 0}/${plugs?.memory_cap_mb ?? 0} MiB）`,
  )
  if (plugs?.active_hooks?.length) {
    const hookNames = plugs.active_hooks
      .slice(0, 6)
      .map((h) => {
        const flags = [h.dns ? 'DNS' : '', h.redirect ? '转发' : ''].filter(Boolean).join('+')
        return `${redactDiagnosticText(h.id, 32)}${flags ? `(${flags})` : ''}`
      })
      .join(', ')
    ecoParts.push(`活跃网络接管：${hookNames}`)
  }
  lines.push(`- **终端与插件**：${ecoParts.join(' · ')}`)

  // Only emit structured alert level + code (never arbitrary free-text messages)
  // and take the newest 5 items (backend returns alerts oldest-to-newest).
  const alerts = status.alerts?.slice(-5) ?? []
  if (alerts.length) {
    lines.push('- **最近告警**：')
    for (const a of alerts) {
      const lvl = redactDiagnosticText(a.level || 'info', 16)
      const code = redactDiagnosticText(a.code || 'alert', 40)
      lines.push(`  - [${lvl}] ${code}`)
    }
  }

  if (report) {
    const overallMap: Record<string, string> = { ok: '全部正常', warn: '存在提醒', fail: '发现问题' }
    const overallLabel = overallMap[report.overall] || report.overall
    const bad = (report.checks ?? []).filter((c) => c.status !== 'ok')
    if (!bad.length) {
      lines.push(`- **网络体检**：${overallLabel}（全部 ${report.checks?.length ?? 0} 项正常，耗时 ${report.duration_ms} ms）`)
    } else {
      lines.push(`- **网络体检**：${overallLabel}（耗时 ${report.duration_ms} ms）`)
      for (const c of bad.slice(0, 8)) {
        const summary = redact(c.summary, 100)
        lines.push(`  - [${c.status}] ${redact(c.label || c.id, 40)}：${summary}`)
      }
    }
  }

  if (network) {
    const nRows = networkRows(network)
    if (nRows.length) {
      lines.push('- **只读网络概况**：')
      for (const [k, v] of nRows) {
        lines.push(`  - ${redact(k, 32)}：${redact(v, 140)}`)
      }
    }
  }

  lines.push('> 已自动剔除常见敏感字段（保留 `<ip-1>`/`<ip-2>`/`<loopback>` 关系代号），公开发送前仍建议人工复核。')
  return lines.join('\n')
}
