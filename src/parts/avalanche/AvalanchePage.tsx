/**
 * Part 2 – Avalanche effect.
 *
 *  Step 1. Enter a key and a data block (hex, or text of up to 16 bytes); encrypt and store the state after every round.
 *  Step 2. Choose a new data block for the same key, or a new key for the same data block.
 *  Step 3. Follow the bit: replay both encryptions one operation at a time (FollowTheBit.tsx).
 *  Step 4. Show, after every round, how many bits differ from the stored run.
 *  Step 5. Break-it lab: the same experiment on AES with a part removed (BreakItLab.tsx).
 *
 * The encryption comes from encryptTrace() (src/aes/cipher.ts); the comparison from src/aes/avalanche.ts.
 */
import { useState } from 'react'
import type { ReactNode } from 'react'
import { compareTraces, flipBit, bitDifference } from '../../aes/avalanche'
import type { AvalancheResult } from '../../aes/avalanche'
import { encryptTrace } from '../../aes/cipher'
import type { EncryptionTrace } from '../../aes/cipher'
import { bytesToText, flipLastCharBit, textToBlock, textToBytes, unpad } from '../../aes/blocks'
import { parseBlock, toHex } from '../../aes/hex'
import type { Block } from '../../aes/types'
import { StateMatrix } from '../../components/StateMatrix'
import { FollowTheBit } from './FollowTheBit'
import { BreakItLab } from './BreakItLab'
import './AvalanchePage.css'

type Format = 'text' | 'hex'

const EXAMPLES: { label: string; key: string; data: string; format: Format }[] = [
  { label: 'FIPS-197 Appendix B', key: '2b7e151628aed2a6abf7158809cf4f3c', data: '3243f6a8885a308d313198a2e0370734', format: 'hex' },
  { label: 'Textbook', key: '0f1571c947d9e8590cb7add6af7f6798', data: '0123456789abcdeffedcba9876543210', format: 'hex' },
  { label: 'All zeros', key: '00000000000000000000000000000000', data: '00000000000000000000000000000000', format: 'hex' },
  { label: 'Text', key: '2b7e151628aed2a6abf7158809cf4f3c', data: 'Hello, AES!', format: 'text' },
]

type Change = 'data' | 'key'

/**
 * Stallings' AES example (Tables 6.5 and 6.6) flips bit 7, the last bit of the first byte:
 * plaintext 01… → 00…, or key 0f… → 0e…. Other inputs start with the very last bit (127) flipped.
 */
const TEXTBOOK = EXAMPLES[1]
const isTextbook = (t: EncryptionTrace) => toHex(t.key) === TEXTBOOK.key && toHex(t.plaintext) === TEXTBOOK.data
const firstFlip = (t: EncryptionTrace) => (isTextbook(t) ? 7 : 127)

/** Readable text of a block: the text without its padding, or null if the block is not text. */
const blockText = (b: Block): string | null => {
  const t = bytesToText(unpad(b) ?? b)
  return t !== null && Array.from(t).every((c) => c.codePointAt(0)! >= 32) ? t : null
}

const randomHex = () => toHex(Array.from(crypto.getRandomValues(new Uint8Array(16))))
const randomBit = () => crypto.getRandomValues(new Uint8Array(1))[0] & 127

/** Hex with a space every 4 bytes, for readability. */
const spaced = (b: Block) => toHex(b).replace(/(.{8})(?!$)/g, '$1 ')

export function AvalanchePage() {
  // Step 1 inputs and the stored first encryption.
  const [keyText, setKeyText] = useState(EXAMPLES[0].key)
  const [dataText, setDataText] = useState(EXAMPLES[0].data)
  const [format, setFormat] = useState<Format>('hex')
  const [plainText, setPlainText] = useState(EXAMPLES[3].data)
  const [stored, setStored] = useState<EncryptionTrace | null>(null)

  // Step 2: what changes, and the new value.
  const [change, setChange] = useState<Change>('data')
  const [newText, setNewText] = useState('')
  const [newPlain, setNewPlain] = useState('')
  // The format the stored data block was entered in; the new data block uses the same one.
  const [storedFormat, setStoredFormat] = useState<Format>('hex')
  // Set when a clicked bit turns the new text block into bytes that are not text: edit it as hex instead.
  const [newForcedHex, setNewForcedHex] = useState(false)

  const key = parseBlock(keyText)
  const data = format === 'text' ? textToBlock(plainText) : parseBlock(dataText)
  const inputsChanged = !!stored && (toHex(stored.key) !== keyText.replace(/\s+/g, '').toLowerCase() ||
    !data || toHex(stored.plaintext) !== toHex(data) || format !== storedFormat)

  const store = () => {
    if (!key || !data) return
    const t = encryptTrace(data, key)
    setStored(t)
    setStoredFormat(format)
    setNewForcedHex(false)
    // Start the second run one bit away from the first, the classic avalanche experiment.
    setNewText(toHex(flipBit(change === 'data' ? data : key, firstFlip(t))))
    if (format === 'text') setNewPlain(flipLastCharBit(plainText))
  }

  const pickChange = (c: Change) => {
    setChange(c)
    setNewForcedHex(false)
    if (stored) setNewText(toHex(flipBit(c === 'data' ? stored.plaintext : stored.key, firstFlip(stored))))
  }

  const newAsText = change === 'data' && storedFormat === 'text' && !newForcedHex
  const original = stored ? (change === 'data' ? stored.plaintext : stored.key) : null
  const newValue = newAsText ? textToBlock(newPlain) : parseBlock(newText)
  const storedText = stored && storedFormat === 'text' ? blockText(stored.plaintext) : null
  /** Flips one bit of the new data block or key (clicked in the bit strip). */
  const toggleBit = (bit: number) => {
    if (!newValue) return
    const next = flipBit(newValue, bit)
    setNewText(toHex(next))
    if (newAsText) {
      const t = blockText(next)
      if (t !== null && toHex(textToBlock(t) ?? []) === toHex(next)) setNewPlain(t)
      else setNewForcedHex(true)
    }
  }

  const result: AvalancheResult | null =
    stored && newValue
      ? compareTraces(
          stored,
          change === 'data' ? encryptTrace(newValue, stored.key) : encryptTrace(stored.plaintext, newValue),
        )
      : null

  return (
    <section className="av">
      <h1 data-eyebrow="Part 2 · Avalanche">The avalanche effect</h1>
      <p className="av-lead">
        A good cipher changes about half of the output bits when a single input bit changes. Encrypt once and store
        the data after every round, then encrypt again with a new data block or a new key and watch the difference
        spread round by round.
      </p>

      {/* Step 1 */}
      <div className="av-card">
        <h2>
          <span className="av-num">1</span> First encryption
        </h2>
        <div className="av-inputs">
          <HexField id="av-key" label="Key (128 bits, 32 hex digits)" value={keyText} onChange={setKeyText} valid={!!key} />
          <div className="av-field">
            <div className="av-data-head">
              <span className="av-label">Data block</span>
              <div className="av-tabs av-format" role="group" aria-label="Data block format">
                <button type="button" aria-pressed={format === 'text'} onClick={() => setFormat('text')}>Text</button>
                <button type="button" aria-pressed={format === 'hex'} onClick={() => setFormat('hex')}>Hex</button>
              </div>
            </div>
            {format === 'text' ? (
              <TextField id="av-data" label="Data block as text (up to 16 bytes)" value={plainText} onChange={setPlainText} block={data} />
            ) : (
              <HexField id="av-data" label="Data block (128 bits, 32 hex digits)" value={dataText} onChange={setDataText} valid={!!data} />
            )}
          </div>
          <div className="av-examples">
            Examples:
            {EXAMPLES.map((ex) => (
              <button
                key={ex.label}
                type="button"
                className="av-chip"
                onClick={() => {
                  setKeyText(ex.key)
                  setFormat(ex.format)
                  if (ex.format === 'text') setPlainText(ex.data)
                  else setDataText(ex.data)
                }}
              >
                {ex.label}
              </button>
            ))}
          </div>
        </div>
        <div className="av-actions">
          <button type="button" className="av-primary" onClick={store} disabled={!key || !data}>
            {stored ? 'Encrypt and store again' : 'Encrypt and store each round'}
          </button>
          {stored && !inputsChanged && (
            <span className="av-muted">
              ✓ Stored 11 round states. Ciphertext <code>{spaced(stored.ciphertext)}</code>
            </span>
          )}
          {inputsChanged && (
            <span className="av-warn" role="status">
              The inputs changed — press the button to store the new run. The comparison below still uses the
              stored one.
            </span>
          )}
        </div>
      </div>

      {/* Step 2 */}
      {stored && original && (
        <div className="av-card">
          <h2>
            <span className="av-num">2</span> Second encryption
          </h2>
          <div className="av-tabs" role="radiogroup" aria-label="What changes">
            <button type="button" role="radio" aria-checked={change === 'data'} onClick={() => pickChange('data')}>
              New data block, same key
            </button>
            <button type="button" role="radio" aria-checked={change === 'key'} onClick={() => pickChange('key')}>
              New key, same data block
            </button>
          </div>

          <p className="av-muted av-fixed">
            {change === 'data' ? 'Key (unchanged): ' : 'Data block (unchanged): '}
            <code>{spaced(change === 'data' ? stored.key : stored.plaintext)}</code>
            {change === 'key' && storedText !== null && <> (“{storedText}”)</>}
          </p>

          {newAsText ? (
            <>
              <p className="av-muted av-fixed">
                Stored text: <b>“{storedText}”</b>. Change a letter and see how many bits that flips.
              </p>
              <TextField
                id="av-new"
                label="New data block as text"
                value={newPlain}
                onChange={setNewPlain}
                block={newValue}
                extra={
                  <button type="button" onClick={() => setNewPlain(storedText ?? '')}>
                    Reset to stored text
                  </button>
                }
              />
            </>
          ) : (
            <HexField
              id="av-new"
              label={change === 'data' ? 'New data block' : 'New key'}
              value={newText}
              onChange={setNewText}
              valid={!!newValue}
              extra={
                <button type="button" onClick={() => setNewText(toHex(flipBit(original, randomBit())))}>
                  Flip 1 random bit
                </button>
              }
            />
          )}
          {newForcedHex && change === 'data' && (
            <p className="av-muted av-fixed">
              That bit makes the block stop being readable text, so it is shown as hex.{' '}
              <button type="button" className="av-chip" onClick={() => { setNewForcedHex(false); setNewPlain(storedText ?? '') }}>
                Back to text
              </button>
            </p>
          )}
          {isTextbook(stored) && (
            <p className="av-muted av-fixed av-book">
              Textbook example: the second {change === 'data' ? 'plaintext' : 'key'} is the one in Stallings Table{' '}
              {change === 'data' ? '6.5' : '6.6'} (bit 7 flipped:{' '}
              <code>{change === 'data' ? '01… → 00…' : '0f… → 0e…'}</code>), so the bit counts below match the book.
            </p>
          )}
          {newValue && (
            <BitStrip a={original} b={newValue} label={change === 'data' ? 'data block' : 'key'} onToggle={toggleBit} />
          )}
        </div>
      )}

      {/* Step 3 */}
      {result && <FollowTheBit result={result} change={change} />}
      {result && <Results result={result} change={change} />}
      {result && <BreakItLab result={result} />}
    </section>
  )
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

function HexField({
  id,
  label,
  value,
  onChange,
  valid,
  extra,
}: {
  id: string
  label: string
  value: string
  onChange: (v: string) => void
  valid: boolean
  extra?: ReactNode
}) {
  const digits = value.replace(/\s+/g, '')
  return (
    <div className="av-field">
      <label htmlFor={id}>{label}</label>
      <div className="av-row">
        <input
          id={id}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={!valid}
          aria-describedby={`${id}-help`}
        />
        {extra}
        <button type="button" onClick={() => onChange(randomHex())}>
          Random
        </button>
      </div>
      <small id={`${id}-help`} className={valid ? 'av-muted' : 'av-error'} role={valid ? undefined : 'alert'}>
        {valid
          ? '✓ 16 bytes'
          : /[^0-9a-fA-F]/.test(digits)
            ? 'Use only hexadecimal digits 0–9 and a–f.'
            : `${digits.length} of 32 hex digits.`}
      </small>
    </div>
  )
}

/** A data block typed as text: UTF-8, at most 16 bytes, filled up to 16 with PKCS#7 padding. */
function TextField({
  id,
  label,
  value,
  onChange,
  block,
  extra,
}: {
  id: string
  label: string
  value: string
  onChange: (v: string) => void
  block: Block | null
  extra?: ReactNode
}) {
  const n = textToBytes(value).length
  return (
    <div className="av-field">
      <label htmlFor={id}>{label}</label>
      <div className="av-row">
        <input
          id={id}
          className="av-text"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={!block}
          aria-describedby={`${id}-help`}
        />
        {extra}
      </div>
      <small id={`${id}-help`} className={block ? 'av-muted' : 'av-error'} role={block ? undefined : 'alert'}>
        {block ? (
          <>
            {n} of 16 bytes
            {n < 16 ? ` + ${16 - n} padding byte${16 - n === 1 ? '' : 's'} (PKCS#7)` : ''} → <code>{spaced(block)}</code>
          </>
        ) : (
          `${n} bytes: AES works on one 16-byte block here, so use at most 16 bytes (accented letters and symbols take 2–4 bytes).`
        )}
      </small>
    </div>
  )
}

/** The 128 bits of the new input, with the bits that differ from the original marked. Click a bit to flip it. */
function BitStrip({ a, b, label, onToggle }: { a: Block; b: Block; label: string; onToggle: (bit: number) => void }) {
  const n = bitDifference(a, b)
  const bits = Array.from({ length: 128 }, (_, i) => {
    const mask = 0x80 >> (i & 7)
    const bit = b[i >> 3] & mask ? 1 : 0
    const diff = (a[i >> 3] ^ b[i >> 3]) & mask
    return (
      <button
        key={i}
        type="button"
        className={diff ? 'av-bit-diff' : undefined}
        title={`Bit ${i} (byte ${i >> 3}): click to flip`}
        aria-label={`Bit ${i}, ${bit}${diff ? ', differs' : ''}. Flip it.`}
        onClick={() => onToggle(i)}
      >
        {bit}
      </button>
    )
  })
  return (
    <div className="av-bits-wrap">
      <p className="av-muted">
        The new {label} differs from the stored one in <b className="av-strong">{n}</b> of 128 bits
        {n === 0 && ' — change at least one bit to see the avalanche'}. <b>Click any bit to flip it</b>; the results
        below update at once.
      </p>
      <div className="av-bits" role="group" aria-label={`The 128 bits of the new ${label}, ${n} differ`}>
        {bits}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

function Results({ result, change }: { result: AvalancheResult; change: Change }) {
  const final = result.rounds[10]
  const later = result.rounds.slice(1)
  const avg = later.reduce((s, r) => s + r.bits, 0) / later.length
  return (
    <div className="av-card">
      <h2>
        <span className="av-num">4</span> Bit mismatch after each round
      </h2>

      <div className="av-stats">
        <div>
          <small>Input difference</small>
          <b>
            {result.inputBits} bit{result.inputBits === 1 ? '' : 's'}
          </b>
          <span className="av-muted">in the {change === 'data' ? 'data block' : 'key'}</span>
        </div>
        <div>
          <small>Ciphertext difference</small>
          <b className="av-strong">{final.bits} / 128 bits</b>
          <span className="av-muted">{final.percent.toFixed(1)} %</span>
        </div>
        <div>
          <small>Average over rounds 1–10</small>
          <b>{avg.toFixed(1)} bits</b>
          <span className="av-muted">ideal ≈ 64 (50 %)</span>
        </div>
      </div>

      <Chart result={result} />

      <div className="av-table-wrap">
        <table className="av-table">
          <thead>
            <tr>
              <th>Round</th>
              <th>First encryption</th>
              <th>Second encryption</th>
              <th>Difference (XOR)</th>
              <th>Bits that differ</th>
            </tr>
          </thead>
          <tbody>
            {result.rounds.map((r) => (
              <tr key={r.round}>
                <th scope="row">{r.round}</th>
                <td>
                  <StateMatrix block={r.stateA} size="sm" tone={r.round === 10 ? 'result' : 'plain'} highlight={r.bytes} />
                </td>
                <td>
                  <StateMatrix block={r.stateB} size="sm" tone={r.round === 10 ? 'result' : 'plain'} highlight={r.bytes} />
                </td>
                <td>
                  <StateMatrix block={r.difference} size="sm" tone="key" />
                </td>
                <td className="av-count">
                  <b>{r.bits}</b> / 128
                  <span className="av-muted"> ({r.percent.toFixed(1)} %)</span>
                  <div className="av-meter" aria-hidden="true">
                    <span style={{ width: `${r.percent}%` }} />
                  </div>
                  <small className="av-muted">
                    {r.bytes.length} of 16 bytes changed
                  </small>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="av-muted av-note">
        Round 0 is the state after the initial AddRoundKey. Highlighted bytes differ between the two runs. In the
        difference matrix, every 1-bit marks a bit that differs.
      </p>
    </div>
  )
}

/** Bar chart of differing bits per round, with the ideal 64-bit (50 %) line. */
function Chart({ result }: { result: AvalancheResult }) {
  const W = 560
  const H = 220
  const pad = { l: 36, r: 12, t: 14, b: 30 }
  const iw = W - pad.l - pad.r
  const ih = H - pad.t - pad.b
  const slot = iw / 11
  const y = (bits: number) => pad.t + ih - (bits / 128) * ih
  return (
    <figure className="av-chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Differing bits per round: ${result.rounds.map((r) => r.bits).join(', ')}`}>
        {[0, 32, 64, 96, 128].map((t) => (
          <g key={t}>
            <line x1={pad.l} x2={W - pad.r} y1={y(t)} y2={y(t)} className={t === 64 ? 'av-ideal' : 'av-grid'} />
            <text x={pad.l - 6} y={y(t) + 4} textAnchor="end" className="av-axis">
              {t}
            </text>
          </g>
        ))}
        <text x={W - pad.r} y={y(64) - 5} textAnchor="end" className="av-axis av-ideal-label">
          ideal 50 %
        </text>
        {result.rounds.map((r) => {
          const x = pad.l + r.round * slot + slot * 0.18
          const w = slot * 0.64
          return (
            <g key={r.round}>
              <rect x={x} y={y(r.bits)} width={w} height={Math.max(0, pad.t + ih - y(r.bits))} rx={3} className="av-bar">
                <title>
                  Round {r.round}: {r.bits} bits ({r.percent.toFixed(1)} %)
                </title>
              </rect>
              <text x={x + w / 2} y={y(r.bits) - 4} textAnchor="middle" className="av-axis av-val">
                {r.bits}
              </text>
              <text x={x + w / 2} y={H - pad.b + 16} textAnchor="middle" className="av-axis">
                {r.round}
              </text>
            </g>
          )
        })}
      </svg>
      <figcaption className="av-muted">Differing bits after each round (0 = after the initial AddRoundKey)</figcaption>
    </figure>
  )
}
