import type { ClipboardEvent, ReactNode } from 'react'
import { cleanHex, hexProblem, toHex } from '../aes/hex'
import { CopyButton } from './CopyButton'
import './HexField.css'

const randomHex = () => toHex(Array.from(crypto.getRandomValues(new Uint8Array(16))))

/**
 * A hex input shared by all parts (key, data block, IV …), so every page behaves the same:
 *  - Copy button;
 *  - pasting `0x2b, 0x7e …`, `2b:7e:…`, `{0x2B,…}` and similar is cleaned to plain hex;
 *  - the message under the field says exactly what is wrong ("31 of 32 hex digits: 1 missing").
 *
 * `part` picks the page's class prefix (rd-, av-, kx-) so the field keeps the page's look.
 */
export function HexField({
  id,
  label,
  value,
  onChange,
  part,
  multi = false,
  extra,
  note,
  random = true,
}: {
  id: string
  /** Leave empty when the page shows its own label for this field. */
  label: string
  value: string
  onChange: (v: string) => void
  part: 'rd' | 'av' | 'kx'
  /** Accept one or more whole blocks instead of exactly one. */
  multi?: boolean
  /** Extra buttons, shown before Random. */
  extra?: ReactNode
  /** Added after the ✓ message when the value is valid, e.g. "same key on every page". */
  note?: ReactNode
  random?: boolean
}) {
  const problem = hexProblem(value, multi)
  const digits = cleanHex(value)
  const n = digits.length / 32
  const cleaned = !problem && digits !== value.replace(/\s+/g, '').toLowerCase()

  // A pasted value with 0x prefixes, commas, colons … is put in the field as plain hex.
  const onPaste = (e: ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData.getData('text')
    const clean = cleanHex(pasted)
    if (!clean || clean === pasted || /[^0-9a-f]/.test(clean)) return
    e.preventDefault()
    const el = e.currentTarget
    const start = el.selectionStart ?? value.length
    const end = el.selectionEnd ?? value.length
    onChange(value.slice(0, start) + clean + value.slice(end))
  }

  return (
    <div className={`hexfield ${part}-field`}>
      {label && <label htmlFor={id}>{label}</label>}
      <div className={`${part}-row`}>
        <input
          id={id}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onPaste={onPaste}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={!!problem}
          aria-describedby={`${id}-help`}
        />
        <CopyButton text={problem ? value : digits} what={label ? label.split(' (')[0].toLowerCase() : 'value'} />
        {extra}
        {random && (
          <button type="button" onClick={() => onChange(randomHex())}>
            Random
          </button>
        )}
      </div>
      <small id={`${id}-help`} className={problem ? `${part}-error` : `${part}-muted`} role={problem ? 'alert' : undefined}>
        {problem ?? (
          <>
            {multi ? `✓ ${n} block${n === 1 ? '' : 's'} of 16 bytes (32 hex digits each)` : '✓ 16 bytes'}
            {cleaned && ' · 0x, commas and other separators ignored'}
            {note && <> · {note}</>}
          </>
        )}
      </small>
    </div>
  )
}
