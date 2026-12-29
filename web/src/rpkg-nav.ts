import type { PluginHookBadge } from './model'

export type Placement = {
  id: string
  title: string
  mount: string
  web_ui_path: string
  direct_ui_url?: string
  icon_url?: string
  running: boolean
  kind: string
}

export const CATEGORY_OWNED_PLUGINS: Readonly<Record<string, 'remote'>> = {
  'ssh-tunnel': 'remote',
  wireguard: 'remote',
  tailscale: 'remote',
}

export function menuPlacements(list: Placement[]): Placement[] {
  return (list ?? []).filter(
    (p) =>
      p.mount === 'menu' &&
      (p.running || p.kind === 'page') &&
      !Object.prototype.hasOwnProperty.call(CATEGORY_OWNED_PLUGINS, p.id),
  )
}

export function formatHookLabel(h: PluginHookBadge): string {
  const kind = h.dns && h.redirect ? 'DNS + 转发' : h.redirect ? '流量转发' : 'DNS'
  return `${kind} · ${h.name}`
}
