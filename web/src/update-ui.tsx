import type { ComponentChildren } from 'preact'
import { LoaderCircle } from 'lucide-preact'
import { parseReleaseNotesBlocks, type ReleaseNoteBlock } from './model'
import type { TransferView } from './rpkg'

export function TransferProgress({ view, children }: { view: TransferView; children?: ComponentChildren }) {
  const { label, ratio, indeterminate, detail } = view
  const hint = detail && <small class="rpkg-progress-meta">{detail}</small>
  return (
    <div class="inset rpkg-progress" role="status" aria-live="polite">
      <div class="row between rpkg-gap-xs">
        <span class="rpkg-progress-label" title={label}>
          <LoaderCircle size={14} class="spin" />
          {label}
        </span>
        {!indeterminate && <span class="rpkg-progress-pct">{Math.round(ratio * 100)}%</span>}
      </div>
      <div class={`rpkg-progress-track ${indeterminate ? 'indeterminate' : ''}`}>
        <div class="rpkg-progress-fill" style={indeterminate ? undefined : { transform: `scaleX(${ratio})` }} />
      </div>
      {children ? <div class="update-progress-foot">{hint}{children}</div> : hint}
    </div>
  )
}

export function ReleaseNotes({ notes, market = false }: { notes?: string; market?: boolean }) {
  const blocks = parseReleaseNotesBlocks(notes)
  if (!blocks.length) return null
  const children: ComponentChildren[] = []
  let items: ReleaseNoteBlock[] = []
  const flushItems = (keyBase: number) => {
    if (!items.length) return
    const batch = items
    items = []
    children.push(
      <ul key={`ul-${keyBase}`}>
        {batch.map((item, idx) => (
          <li key={idx}>
            {item.title ? (
              <>
                <strong>{item.title}</strong>
                {item.text ? `：${item.text}` : ''}
              </>
            ) : (
              item.text
            )}
          </li>
        ))}
      </ul>,
    )
  }
  blocks.forEach((block, i) => {
    if (block.kind === 'item') {
      items.push(block)
      return
    }
    flushItems(i)
    if (block.kind === 'heading') {
      children.push(<h4 key={`h-${i}`}>{block.text}</h4>)
    } else {
      children.push(<p key={`p-${i}`}>{block.text}</p>)
    }
  })
  flushItems(blocks.length)
  if (!market) return <div class="update-notes">{children}</div>
  return (
    <div class="stack tight">
      <span class="field-label">更新说明</span>
      <div class="rpkg-release-body update-notes">{children}</div>
    </div>
  )
}
