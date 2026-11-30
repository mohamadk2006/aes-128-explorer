/**
 * Part 2 – Break-it lab: why does AES need every one of its parts?
 *
 * The student removes MixColumns or ShiftRows, or swaps the S-box for a linear one, and the same
 * avalanche experiment (same two inputs as above) runs again on the broken cipher:
 *  - a chart of differing bits per round, real AES vs broken;
 *  - a verdict: does the change still reach every byte, and is the output difference unpredictable?
 *  - a predictability test: the same input difference on 8 random key/data pairs.
 *
 * Logic: encryptTraceWeakened() and outputDifference() in src/aes/avalanche.ts.
 */
import { useMemo, useState } from 'react'
import { useStored } from '../../store'
import { compareTraces, encryptTraceWeakened, outputDifference, xorBlocks, bitDifference } from '../../aes/avalanche'
import type { AvalancheResult, Weakening } from '../../aes/avalanche'
import { toHex } from '../../aes/hex'
import type { Block } from '../../aes/types'
import { Icon } from '../../components/Icon'
import './BreakItLab.css'

type Part = keyof Weakening

const PARTS: { id: Part; label: string; op: string; why: string }[] = [
  {
    id: 'noMixColumns',
    label: 'Remove MixColumns',
    op: 'MixColumns',
    why: 'MixColumns is the only step that mixes different bytes together. Without it, SubBytes and AddRoundKey work on each byte alone and ShiftRows only moves bytes, so a changed byte stays one changed byte for all 10 rounds.',
  },
  {
    id: 'noShiftRows',
    label: 'Remove ShiftRows',
    op: 'ShiftRows',
    why: 'MixColumns only mixes the 4 bytes inside one column. ShiftRows is what moves bytes to other columns. Without it, a change that starts in one column stays in that column: at most 4 of the 16 bytes ever differ.',
  },
  {
    id: 'linearSBox',
    label: 'Make the S-box linear',
    op: 'SubBytes',
    why: 'The real S-box is "inverse in GF(2⁸), then an affine map". Here only the affine map is kept. Every step is now linear, so the output difference depends only on the input difference, never on the key or the data. The bits still look scrambled, but an attacker can predict exactly how a difference travels. This is what differential cryptanalysis exploits, and why SubBytes, the only non-linear step of AES, is essential.',
  },
]

const SAMPLES = 8
const randomBlock = (): Block => Array.from(crypto.getRandomValues(new Uint8Array(16)))
const newPairs = () => Array.from({ length: SAMPLES }, () => ({ p: randomBlock(), k: randomBlock() }))

export function BreakItLab({ result }: { result: AvalancheResult }) {
  const [open, setOpen] = useStored('av:lab-open', false)
  const [w, setW] = useStored<Weakening>('av:lab-w', { noMixColumns: true })
  const [pairs, setPairs] = useState(newPairs)

  const { first, second } = result
  const broken = useMemo(
    () =>
      compareTraces(
        encryptTraceWeakened(first.plaintext, first.key, w),
        encryptTraceWeakened(second.plaintext, second.key, w),
      ),
    [first, second, w],
  )
  // The input difference of the experiment above, applied to other key/data pairs.
  const dPlain = xorBlocks(first.plaintext, second.plaintext)
  const dKey = xorBlocks(first.key, second.key)
  const test = useMemo(() => {
    const dp = xorBlocks(first.plaintext, second.plaintext)
    const dk = xorBlocks(first.key, second.key)
    const run = (wk: Weakening) => pairs.map(({ p, k }) => toHex(outputDifference(p, k, dp, dk, wk)))
    return { real: run({}), broken: run(w) }
  }, [pairs, w, first, second])

  const anyBroken = PARTS.some((p) => w[p.id])
  const final = broken.rounds[10]
  const maxBytes = Math.max(...broken.rounds.map((r) => r.bytes.length))
  const distinct = new Set(test.broken).size
  const verdict: { ok: boolean; title: string; text: string } = !anyBroken
    ? { ok: true, title: 'This is real AES', text: 'Choose a part to remove and see what happens.' }
    : maxBytes < 16
      ? {
          ok: false,
          title: 'Broken: the change is trapped',
          text: `At most ${maxBytes} of the 16 bytes ever ${maxBytes === 1 ? 'differs' : 'differ'}, in every round. The rest of the block never notices the change, so an attacker can break the cipher piece by piece instead of all 128 bits at once.`,
        }
      : distinct === 1
        ? {
            ok: false,
            title: 'Broken: the difference is predictable',
            text: `${final.bits} bits differ, so it looks like a good avalanche. But the same input change gave the same output difference for all ${SAMPLES} random keys and data blocks below. A good avalanche count alone is not enough.`,
          }
        : { ok: true, title: 'Still looks secure', text: 'The change reaches every byte and the output difference changes with the key.' }

  if (!open)
    return (
      <div className="av-card av-lab av-lab-closed">
        <h2>
          <span className="av-num">5</span> Break-it lab <small className="av-lab-opt">optional</small>
        </h2>
        <p className="av-muted">
          Why does AES need SubBytes, ShiftRows <i>and</i> MixColumns? Remove one and run the same experiment on the
          broken cipher.
        </p>
        <button type="button" className="av-lab-open" onClick={() => setOpen(true)}>
          <Icon name="zap" size={16} /> Open the lab
        </button>
      </div>
    )

  return (
    <div className="av-card av-lab">
      <div className="av-lab-head">
        <h2>
          <span className="av-num">5</span> Break-it lab <small className="av-lab-opt">optional</small>
        </h2>
        <button type="button" className="av-chip" onClick={() => setOpen(false)}>
          Hide
        </button>
      </div>
      <p className="av-muted av-lab-intro">
        Same two inputs as above, but encrypted with a broken AES. Turn parts off and compare with the real thing.
      </p>

      <div className="av-lab-toggles" role="group" aria-label="Parts of AES to break">
        {PARTS.map((p) => (
          <label key={p.id} className="av-lab-toggle" data-op={p.op}>
            <input
              type="checkbox"
              checked={!!w[p.id]}
              onChange={(e) => setW({ ...w, [p.id]: e.target.checked })}
            />
            <span>{p.label}</span>
          </label>
        ))}
      </div>

      <div className={`av-lab-verdict ${verdict.ok ? 'ok' : 'bad'}`} role="status">
        <b>{verdict.ok ? '✓' : '✗'} {verdict.title}</b>
        <span>{verdict.text}</span>
      </div>

      <div className="av-lab-grid">
        <LineChart real={result} broken={broken} anyBroken={anyBroken} />
        <div className="av-lab-nums">
          <Stat label="Ciphertext difference" real={`${result.rounds[10].bits} bits`} broken={`${final.bits} bits`} show={anyBroken} />
          <Stat
            label="Bytes that differ at the end"
            real={`${result.rounds[10].bytes.length} / 16`}
            broken={`${final.bytes.length} / 16`}
            show={anyBroken}
          />
          <Stat
            label={`Different outputs for ${SAMPLES} random keys`}
            real={`${new Set(test.real).size} / ${SAMPLES}`}
            broken={`${distinct} / ${SAMPLES}`}
            show={anyBroken}
          />
        </div>
      </div>

      {PARTS.filter((p) => w[p.id]).map((p) => (
        <p key={p.id} className="av-lab-why" data-op={p.op}>
          <b>{p.label}:</b> {p.why}
        </p>
      ))}

      <details className="av-lab-test">
        <summary>
          Predictability test: the same input change on {SAMPLES} random keys and data blocks
        </summary>
        <p className="av-muted">
          Each row encrypts a random data block with a random key, then again with the same{' '}
          {bitDifference(dKey, Array(16).fill(0)) ? 'key' : 'data'} change as your experiment (
          {bitDifference(dPlain, Array(16).fill(0)) + bitDifference(dKey, Array(16).fill(0))} bit), and shows the
          ciphertext difference. Real AES gives a different difference every time; a linear cipher gives the same one.
        </p>
        <div className="av-table-wrap">
          <table className="av-table av-lab-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Real AES</th>
                <th>{anyBroken ? 'Broken AES' : 'Broken AES (choose a part)'}</th>
              </tr>
            </thead>
            <tbody>
              {pairs.map((_, i) => (
                <tr key={i}>
                  <th scope="row">{i + 1}</th>
                  <td>
                    <code>{test.real[i]}</code>
                  </td>
                  <td>
                    <code className={anyBroken && distinct === 1 ? 'av-lab-same' : undefined}>{test.broken[i]}</code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <button type="button" onClick={() => setPairs(newPairs())}>
          Try {SAMPLES} new random keys
        </button>
      </details>
    </div>
  )
}

function Stat({ label, real, broken, show }: { label: string; real: string; broken: string; show: boolean }) {
  return (
    <div className="av-lab-stat">
      <small>{label}</small>
      <span>
        <i className="real">Real</i> <b>{real}</b>
      </span>
      {show && (
        <span>
          <i className="broken">Broken</i> <b className="av-strong">{broken}</b>
        </span>
      )}
    </div>
  )
}

/** Differing bits per round: real AES (dashed) and the broken cipher (solid). */
function LineChart({ real, broken, anyBroken }: { real: AvalancheResult; broken: AvalancheResult; anyBroken: boolean }) {
  const W = 460
  const H = 220
  const pad = { l: 34, r: 12, t: 14, b: 30 }
  const x = (r: number) => pad.l + (r / 10) * (W - pad.l - pad.r)
  const y = (bits: number) => pad.t + (1 - bits / 128) * (H - pad.t - pad.b)
  const path = (res: AvalancheResult) => res.rounds.map((r, i) => `${i ? 'L' : 'M'}${x(r.round)},${y(r.bits)}`).join(' ')
  return (
    <figure className="av-lab-chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Differing bits per round, real versus broken AES">
        {[0, 32, 64, 96, 128].map((t) => (
          <g key={t}>
            <line x1={pad.l} x2={W - pad.r} y1={y(t)} y2={y(t)} className={t === 64 ? 'av-ideal' : 'av-grid'} />
            <text x={pad.l - 6} y={y(t) + 4} textAnchor="end" className="av-axis">
              {t}
            </text>
          </g>
        ))}
        {real.rounds.map((r) => (
          <text key={r.round} x={x(r.round)} y={H - pad.b + 16} textAnchor="middle" className="av-axis">
            {r.round}
          </text>
        ))}
        <path d={path(real)} className="av-lab-real" />
        {anyBroken && <path d={path(broken)} className="av-lab-broken" key={path(broken)} />}
        {anyBroken &&
          broken.rounds.map((r) => <circle key={r.round} cx={x(r.round)} cy={y(r.bits)} r={3.5} className="av-lab-dot" />)}
      </svg>
      <figcaption className="av-muted">
        <span className="av-lab-key real" /> Real AES <span className="av-lab-key broken" /> Broken AES · differing bits
        after each round
      </figcaption>
    </figure>
  )
}
