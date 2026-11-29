/**
 * Part 2 – "Follow the bit": replays the two encryptions one operation at a time and shows
 * how the difference between them spreads through the 4×4 state.
 *
 *  - Big grid: the difference state (run 1 ⊕ run 2). Bytes that start to differ at this step light up
 *    in the colour of the operation that caused it (SubBytes violet, ShiftRows blue, MixColumns green,
 *    AddRoundKey amber); bytes that already differed are rose.
 *  - Narration: what the operation did to the difference, with the real numbers.
 *  - Trail: one row of 128 bits per operation, so the whole spread can be seen at a glance.
 *
 * The frames come from diffFrames() in src/aes/avalanche.ts.
 */
import { useEffect, useMemo, useState } from 'react'
import { useStored } from '../../store'
import type { CSSProperties, KeyboardEvent, ReactNode } from 'react'
import { diffFrames } from '../../aes/avalanche'
import type { AvalancheResult, DiffFrame } from '../../aes/avalanche'
import { hex2 } from '../../aes/hex'
import { StateMatrix } from '../../components/StateMatrix'
import { Icon } from '../../components/Icon'
import './FollowTheBit.css'

type Change = 'data' | 'key'

/** Play speeds, in milliseconds per step: the same as the Play button on the Rounds page. */
const SPEEDS = [
  { label: 'Slow', ms: 2200 },
  { label: 'Normal', ms: 1300 },
  { label: 'Fast', ms: 600 },
] as const

const SHORT: Record<DiffFrame['step'], string> = {
  Start: 'Input',
  SubBytes: 'Sub',
  ShiftRows: 'Shift',
  MixColumns: 'Mix',
  AddRoundKey: 'Key',
}

const row = (i: number) => i % 4
const col = (i: number) => Math.floor(i / 4)
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`
const cols = (bytes: readonly number[]) => [...new Set(bytes.map(col))].sort((a, b) => a - b)
const list = (xs: readonly number[]) =>
  xs.length <= 1 ? xs.join('') : `${xs.slice(0, -1).join(', ')} and ${xs[xs.length - 1]}`

export function FollowTheBit({ result, change }: { result: AvalancheResult; change: Change }) {
  const frames = useMemo(() => diffFrames(result.first, result.second), [result])
  const [pos, setPos] = useState(0)
  const [playing, setPlaying] = useState(false)
  const [speed, setSpeed] = useStored<number>('av:fb-speed', SPEEDS[1].ms)
  // Optional: closed until the student asks for it, so the page stays short.
  const [open, setOpen] = useStored('av:fb-open', false)
  const last = frames.length - 1

  // Restart from the input whenever the two encryptions change.
  const id = frames.map((f) => f.bits).join(',') + hex2(frames[0].difference[0])
  const [seen, setSeen] = useState(id)
  if (seen !== id) {
    setSeen(id)
    setPos(0)
    setPlaying(false)
  }

  // Playback stops by itself at the last step.
  const isPlaying = playing && pos < last
  useEffect(() => {
    if (!isPlaying) return
    const t = window.setTimeout(() => setPos((p) => Math.min(p + 1, last)), speed)
    return () => window.clearTimeout(t)
  }, [isPlaying, pos, last, speed])

  const frame = frames[pos]
  const prev = pos > 0 ? frames[pos - 1] : null
  const go = (p: number) => {
    setPlaying(false)
    setPos(Math.max(0, Math.min(last, p)))
  }
  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'ArrowRight') go(pos + 1)
    else if (e.key === 'ArrowLeft') go(pos - 1)
    else return
    e.preventDefault()
  }

  if (!open)
    return (
      <div className="av-card av-fb av-fb-closed">
        <h2>
          <span className="av-num">3</span> Follow the bit <small className="av-fb-opt">optional</small>
        </h2>
        <p className="av-muted">
          Want to see <i>how</i> one bit turns into {frames[last].bits}? Replay both encryptions one operation at a
          time and watch SubBytes, ShiftRows and MixColumns spread the difference.
        </p>
        <button type="button" className="av-fb-open" onClick={() => setOpen(true)}>
          <Icon name="play" size={16} /> Show the step-by-step replay
        </button>
      </div>
    )

  return (
    <div className="av-card av-fb" onKeyDown={onKey}>
      <div className="av-fb-head">
        <h2>
          <span className="av-num">3</span> Follow the bit <small className="av-fb-opt">optional</small>
        </h2>
        <button
          type="button"
          className="av-chip"
          onClick={() => {
            setPlaying(false)
            setOpen(false)
          }}
        >
          Hide
        </button>
      </div>
      <p className="av-muted av-fb-intro">
        Replay both encryptions one operation at a time and watch the difference spread through the state. Press{' '}
        <b>Play</b>, or step with <kbd>←</kbd> <kbd>→</kbd>. To follow a different bit, click it in the bit strip
        above.
      </p>

      <RoundPicker frames={frames} pos={pos} go={go} />

      <div className="av-fb-stage">
        <div className="av-fb-main">
          <p className="av-fb-where">
            <span>Round {frame.round}</span>
            {frame.step === 'Start' ? (
              <span className="op-tag">Inputs</span>
            ) : (
              <span className="op-tag" data-op={frame.step}>
                {frame.step}
                {frame.step === 'AddRoundKey' && ` (K${frame.round})`}
              </span>
            )}
            <small className="av-muted">
              step {pos + 1} of {frames.length}
            </small>
          </p>
          <DiffGrid frame={frame} prev={prev} key={pos} />
          <div className="av-fb-count" aria-live="polite">
            <b>{frame.bits}</b>
            <span>
              of 128 bits differ · {plural(frame.bytes.length, 'byte')}
              {prev && frame.bits !== prev.bits && (
                <em className={frame.bits > prev.bits ? 'up' : 'down'}>
                  {frame.bits > prev.bits ? '+' : '−'}
                  {Math.abs(frame.bits - prev.bits)}
                </em>
              )}
            </span>
          </div>
        </div>

        <div className="av-fb-side">
          {isPlaying && (
            // Fills up until the next step, so the reader knows how long they have.
            <div
              className="av-fb-timer"
              key={`t${pos}`}
              style={{ '--t': `${speed}ms` } as CSSProperties}
              aria-hidden="true"
            >
              <span />
            </div>
          )}
          <div className="av-fb-say" key={pos} data-op={frame.step === 'Start' ? undefined : frame.step}>
            {narrate(frame, prev, change)}
          </div>
          <div className="av-fb-runs">
            <StateMatrix block={frame.stateA} size="sm" label="Run 1" highlight={frame.bytes} />
            <span className="av-fb-xor">⊕</span>
            <StateMatrix block={frame.stateB} size="sm" label="Run 2" highlight={frame.bytes} />
          </div>
        </div>
      </div>

      {/* Same controls, in the same order and colours, as the Play bar on the Rounds page. */}
      <div className="av-fb-controls">
        <button
          type="button"
          className={`av-fb-play${isPlaying ? ' on' : ''}`}
          aria-pressed={isPlaying}
          onClick={() => {
            if (isPlaying) return setPlaying(false)
            if (pos >= last) setPos(0)
            setPlaying(true)
          }}
        >
          {isPlaying ? '❚❚ Pause' : pos >= last ? '▶ Replay' : '▶ Play'}
        </button>
        <label className="av-fb-speed">
          <span>Speed</span>
          <select value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
            {SPEEDS.map((s) => (
              <option key={s.ms} value={s.ms}>
                {s.label}
              </option>
            ))}
          </select>
        </label>
        <button type="button" onClick={() => go(0)} disabled={pos === 0}>
          Restart
        </button>
        <button type="button" onClick={() => go(pos - 1)} disabled={pos === 0}>
          ← Back
        </button>
        <button type="button" className="av-primary" onClick={() => go(pos + 1)} disabled={pos === last}>
          {pos === last ? 'Done ✓' : 'Next →'}
        </button>
      </div>

      <Trail frames={frames} pos={pos} go={go} />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Round picker: jump to the start of any round
// ---------------------------------------------------------------------------

function RoundPicker({ frames, pos, go }: { frames: DiffFrame[]; pos: number; go: (p: number) => void }) {
  return (
    <div className="av-fb-rounds" role="group" aria-label="Jump to a round">
      {Array.from({ length: 11 }, (_, r) => {
        // Round 0 starts at the inputs; round r ≥ 1 starts at its SubBytes.
        const start = r === 0 ? 0 : frames.findIndex((f) => f.round === r)
        const current = frames[pos].round === r
        return (
          <button key={r} type="button" aria-pressed={current} onClick={() => go(start)} title={`Jump to round ${r}`}>
            {r}
          </button>
        )
      })}
    </div>
  )
}

// ---------------------------------------------------------------------------
// The difference state: 16 bytes, each with its 8 bits
// ---------------------------------------------------------------------------

function DiffGrid({ frame, prev }: { frame: DiffFrame; prev: DiffFrame | null }) {
  const op = frame.step === 'Start' ? undefined : frame.step
  // Columns that MixColumns mixed (they contained a difference before).
  const mixed = frame.step === 'MixColumns' && prev ? cols(prev.bytes) : []
  const cells = []
  for (let r = 0; r < 4; r++)
    for (let c = 0; c < 4; c++) {
      const i = r + 4 * c
      const v = frame.difference[i]
      const isNew = frame.added.includes(i)
      // A byte that ShiftRows moved here (rows 1–3) and that carries a difference.
      const moved = frame.step === 'ShiftRows' && r > 0 && v !== 0
      const cls = ['av-fb-cell', v ? 'on' : '', isNew ? 'new' : '', moved ? 'moved' : '', mixed.includes(c) ? 'mixcol' : '']
      const bits = Array.from({ length: 8 }, (_, b) => (v >> (7 - b)) & 1)
      cells.push(
        <div
          key={i}
          className={cls.filter(Boolean).join(' ')}
          data-op={isNew || moved ? op : undefined}
          style={{ '--n': r * 4 + c, '--dx': moved ? r : 0 } as CSSProperties}
          title={`Row ${r}, column ${c}: ${v ? `${bits.filter(Boolean).length} bits differ` : 'no difference'}`}
        >
          <span className="av-fb-hex">{hex2(v)}</span>
          <span className="av-fb-bits" aria-hidden="true">
            {bits.map((b, k) => (
              <i key={k} className={b ? 'x' : undefined} />
            ))}
          </span>
        </div>,
      )
    }
  return (
    <figure className="av-fb-grid-wrap">
      <div
        className="av-fb-grid"
        role="img"
        aria-label={`Difference state: ${frame.bits} bits differ in ${frame.bytes.length} bytes`}
      >
        {cells}
      </div>
      <figcaption className="av-muted">Difference = Run 1 ⊕ Run 2 · every lit square is a bit that differs</figcaption>
    </figure>
  )
}

// ---------------------------------------------------------------------------
// What happened at this step, in words
// ---------------------------------------------------------------------------

function narrate(f: DiffFrame, prev: DiffFrame | null, change: Change): ReactNode {
  const n = f.bytes.length
  if (f.step === 'Start') {
    if (change === 'key' || f.bits === 0)
      return (
        <>
          <b>The two data blocks are identical.</b> Only the keys differ, so there is no difference yet. Watch the
          first AddRoundKey bring the key difference into the state.
        </>
      )
    return (
      <>
        <b>
          The two data blocks differ in {plural(f.bits, 'bit')}
          {n > 0 && `, in ${plural(n, 'byte')}`}.
        </b>{' '}
        Each square below is one bit; lit squares are the bits that differ. Press <b>Next</b> to see what each AES
        operation does to this difference.
      </>
    )
  }
  if (!prev) return null
  const d = f.bits - prev.bits

  switch (f.step) {
    case 'AddRoundKey':
      if (!f.keyBits)
        return (
          <>
            <b>No change: still {plural(f.bits, 'bit')}.</b> Both runs XOR the <i>same</i> round key K{f.round}, and
            (a ⊕ k) ⊕ (b ⊕ k) = a ⊕ b, so the key cancels out. AddRoundKey hides the data, but it does not spread a
            difference.
          </>
        )
      return (
        <>
          <b>
            The round keys K{f.round} differ in {plural(f.keyBits, 'bit')}, so the difference changes:{' '}
            {prev.bits} → {f.bits} bits.
          </b>{' '}
          When the keys differ, every AddRoundKey injects new differences. The key schedule spreads a 1-bit key change
          over more and more round-key bits each round.
        </>
      )
    case 'SubBytes':
      return (
        <>
          <b>
            {prev.bits} → {f.bits} bits, still in {plural(n, 'byte')}.
          </b>{' '}
          The S-box is <b>non-linear</b>: changing even one input bit of a byte changes about half of its 8 output
          bits. But it works on each byte alone, so the difference cannot leave its byte. This is <b>confusion</b>.
        </>
      )
    case 'ShiftRows': {
      const moved = f.bytes.filter((i) => row(i) > 0)
      return (
        <>
          <b>Still {plural(f.bits, 'bit')}: ShiftRows creates no new difference.</b> It only moves bytes: rows 1, 2
          and 3 rotate left by 1, 2 and 3.{' '}
          {moved.length > 0 ? (
            <>
              {plural(moved.length, 'differing byte')} moved to a new column, so the difference now sits in column
              {cols(f.bytes).length === 1 ? '' : 's'} {list(cols(f.bytes))}, ready for MixColumns to spread it further.
            </>
          ) : (
            <>The difference is in row 0, which does not move.</>
          )}
        </>
      )
    }
    case 'MixColumns': {
      const before = cols(prev.bytes)
      return (
        <>
          <b>
            {plural(prev.bytes.length, 'byte')} → {plural(n, 'byte')} ({d >= 0 ? '+' : '−'}
            {Math.abs(d)} bits).
          </b>{' '}
          MixColumns mixes the 4 bytes of each column, so one differing byte makes the{' '}
          <b>whole column</b> differ
          {before.length > 0 && ` (column${before.length === 1 ? '' : 's'} ${list(before)})`}. This is{' '}
          <b>diffusion</b>
          {n === 16 ? ': now every byte of the state differs.' : '.'}
        </>
      )
    }
  }
}

// ---------------------------------------------------------------------------
// Trail: one row of 128 bits per operation
// ---------------------------------------------------------------------------

function Trail({ frames, pos, go }: { frames: DiffFrame[]; pos: number; go: (p: number) => void }) {
  const LABEL = 96
  const CELL = 4
  const ROW = 11
  const W = LABEL + 128 * CELL + 34
  const H = frames.length * ROW
  return (
    <figure className="av-fb-trail">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Bit differences after every operation">
        {[32, 64, 96].map((b) => (
          <line key={b} x1={LABEL + b * CELL} x2={LABEL + b * CELL} y1={0} y2={H} className="av-fb-word" />
        ))}
        {frames.map((f, k) => {
          const y = k * ROW
          const future = k > pos
          const bitRects = []
          if (!future)
            for (let b = 0; b < 128; b++)
              if ((f.difference[b >> 3] >> (7 - (b & 7))) & 1)
                bitRects.push(<rect key={b} x={LABEL + b * CELL} y={y + 1} width={CELL - 1} height={ROW - 2} />)
          return (
            <g
              key={k}
              className={`av-fb-trow${k === pos ? ' now' : ''}${future ? ' future' : ''}`}
              data-op={f.step === 'Start' ? undefined : f.step}
              onClick={() => go(k)}
            >
              <title>
                Round {f.round} · {f.step}: {f.bits} bits
              </title>
              <rect className="av-fb-hit" x={0} y={y} width={W} height={ROW} />
              <rect className="av-fb-bg" x={LABEL} y={y + 1} width={128 * CELL - 1} height={ROW - 2} />
              {(f.step === 'Start' || (f.round > 0 && f.step === 'SubBytes') || (f.round === 0 && k === 1)) && (
                <text x={0} y={y + ROW - 2} className="av-fb-rlabel">
                  {f.step === 'Start' ? 'input' : `round ${f.round}`}
                </text>
              )}
              {f.step !== 'Start' && (
                <text x={LABEL - 4} y={y + ROW - 2} textAnchor="end" className="av-fb-slabel">
                  {SHORT[f.step]}
                </text>
              )}
              <g className="av-fb-on">{bitRects}</g>
              {!future && (
                <text x={LABEL + 128 * CELL + 5} y={y + ROW - 2} className="av-fb-n">
                  {f.bits}
                </text>
              )}
            </g>
          )
        })}
      </svg>
      <figcaption className="av-muted">
        The trail: one row per operation, 128 bits wide. Rows appear as you play; click a row to jump to it.
      </figcaption>
    </figure>
  )
}
