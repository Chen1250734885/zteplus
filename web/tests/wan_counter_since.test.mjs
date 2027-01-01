import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { formatCounterSince } from '../src/traffic-stats.ts'

test('formatCounterSince renders the counter start in local time', () => {
  const now = new Date(2027, 0, 1, 14, 0, 0)
  const start = new Date(2027, 0, 1, 13, 7, 30)
  assert.equal(formatCounterSince(start.toISOString(), false, now), '累计自 01-01 13:07 起')
  assert.equal(formatCounterSince(start.toISOString(), true, now), '累计起点不晚于 01-01 13:07')
  // A start from an earlier year keeps the year so the span stays unambiguous.
  const lastYear = new Date(2026, 11, 31, 23, 40, 0)
  assert.equal(formatCounterSince(lastYear.toISOString(), false, now), '累计自 2026-12-31 23:40 起')
})

test('formatCounterSince hides missing, zero or bogus timestamps', () => {
  const now = new Date(2027, 0, 1, 14, 0, 0)
  assert.equal(formatCounterSince(undefined, false, now), '')
  assert.equal(formatCounterSince('', false, now), '')
  assert.equal(formatCounterSince('0001-01-01T00:00:00Z', false, now), '')
  assert.equal(formatCounterSince('not-a-date', false, now), '')
  assert.equal(formatCounterSince('1970-01-01T00:00:10Z', false, now), '')
})

test('WAN stats cards render the counter start for single and dual WAN', () => {
  const src = readFileSync(new URL('../src/traffic.tsx', import.meta.url), 'utf8')
  assert.match(src, /import\s*\{[^}]*formatCounterSince[^}]*\}\s*from '\.\/traffic-stats'/)
  // Single-WAN card explains the scope and shows the counter start.
  assert.match(src, /const since = formatCounterSince\(wan\.counter_since, wan\.counter_since_estimated\)/)
  assert.match(src, /class="wan-since wan-since-agg"/)
  // Dual-WAN per-interface card shows its own counter start.
  assert.match(src, /formatCounterSince\(w\.counter_since, w\.counter_since_estimated\)/)
  assert.match(src, /class="wan-since wan-since-card"/)
})
