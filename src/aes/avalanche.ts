/**
 * Avalanche effect analysis (owner: Part 2 – Avalanche).
 *
 * Compares two AES-128 encryptions round by round: after every round r (0 … 10) it counts how
 * many of the 128 state bits differ between the two runs. Built on encryptTrace() from cipher.ts,
 * so there is no second AES implementation here.
 *
 * Bit numbering: bit 0 is the most significant bit of byte 0, bit 127 the least significant bit
 * of byte 15 — i.e. the order in which the bits appear when the block is written in hex.
 */
import { addRoundKey, encryptTrace, mixColumns, shiftRows, subBytes } from './cipher'
import { expandKey } from './keyExpansion'
import type { EncryptionTrace, StepName } from './cipher'
import type { Block } from './types'

/** Number of 1-bits in a byte (0–8). */
export function popcount8(b: number): number {
  let n = 0
  for (let x = b & 0xff; x; x >>= 1) n += x & 1
  return n
}

/** Byte-wise XOR of two blocks: the 1-bits mark the positions where they differ. */
export function xorBlocks(a: Block, b: Block): Block {
  if (a.length !== b.length) throw new Error(`Blocks differ in length: ${a.length} vs ${b.length}`)
  return a.map((x, i) => x ^ b[i])
}

/** Number of bits in which two blocks differ (Hamming distance), 0 … 8·length. */
export function bitDifference(a: Block, b: Block): number {
  return xorBlocks(a, b).reduce((sum, x) => sum + popcount8(x), 0)
}

/** Indices (0–15) of the bytes that are not equal in the two blocks. */
export function differingBytes(a: Block, b: Block): number[] {
  const out: number[] = []
  a.forEach((x, i) => {
    if (x !== b[i]) out.push(i)
  })
  return out
}

/** Returns a copy of the block with one bit inverted (bit 0 = MSB of byte 0, see top of file). */
export function flipBit(block: Block, bit: number): Block {
  if (!Number.isInteger(bit) || bit < 0 || bit >= block.length * 8) throw new Error(`Bit index out of range: ${bit}`)
  const out = block.slice()
  out[bit >> 3] ^= 0x80 >> (bit & 7)
  return out
}

/** How the two encryptions differ in one round. */
export interface RoundComparison {
  /** 0 = after the initial AddRoundKey, 1 … 10 = after that round. */
  round: number
  /** State at the end of this round in the first and the second encryption. */
  stateA: Block
  stateB: Block
  /** stateA ⊕ stateB. */
  difference: Block
  /** Number of differing bits (0–128). */
  bits: number
  /** bits / 128 × 100. */
  percent: number
  /** Indices of the bytes that differ, for highlighting in the state matrix. */
  bytes: number[]
}

export interface AvalancheResult {
  first: EncryptionTrace
  second: EncryptionTrace
  /** Bits that differ in the inputs: plaintexts for a data change, keys for a key change. */
  inputBits: number
  /** rounds[0] … rounds[10]. */
  rounds: RoundComparison[]
}

/** Compares two stored encryption traces round by round. */
export function compareTraces(first: EncryptionTrace, second: EncryptionTrace): AvalancheResult {
  const rounds = first.rounds.map((ra, r): RoundComparison => {
    const stateA = ra.state
    const stateB = second.rounds[r].state
    const bits = bitDifference(stateA, stateB)
    return {
      round: r,
      stateA,
      stateB,
      difference: xorBlocks(stateA, stateB),
      bits,
      percent: (bits / 128) * 100,
      bytes: differingBytes(stateA, stateB),
    }
  })
  const inputBits = bitDifference(first.plaintext, second.plaintext) + bitDifference(first.key, second.key)
  return { first, second, inputBits, rounds }
}

/** Encrypts both (plaintext, key) pairs and compares them round by round. */
export function avalanche(plaintextA: Block, keyA: Block, plaintextB: Block, keyB: Block): AvalancheResult {
  return compareTraces(encryptTrace(plaintextA, keyA), encryptTrace(plaintextB, keyB))
}

// ---------------------------------------------------------------------------
// Step by step: the difference after every single operation ("Follow the bit")
// ---------------------------------------------------------------------------

/** 'Start' is the input of round 0 (the two data blocks); the others are the four AES operations. */
export type DiffStep = 'Start' | StepName

/** The difference between the two encryptions right after one operation. */
export interface DiffFrame {
  /** Round 0 … 10 the operation belongs to. */
  round: number
  step: DiffStep
  stateA: Block
  stateB: Block
  /** stateA ⊕ stateB. */
  difference: Block
  /** Number of differing bits (0–128). */
  bits: number
  /** Indices of the differing bytes. */
  bytes: number[]
  /** Bytes that differ now but did not differ before this operation. */
  added: number[]
  /** For AddRoundKey: bits in which the two round keys differ (0 when only the data block changed). */
  keyBits?: number
}

/**
 * Lists the difference after every operation of both encryptions:
 * Start, then round 0 AddRoundKey, then SubBytes / ShiftRows / MixColumns / AddRoundKey for rounds 1–9,
 * then SubBytes / ShiftRows / AddRoundKey for round 10 — 41 frames in total.
 */
export function diffFrames(first: EncryptionTrace, second: EncryptionTrace): DiffFrame[] {
  const frames: DiffFrame[] = []
  const push = (round: number, step: DiffStep, stateA: Block, stateB: Block, keyBits?: number) => {
    const bytes = differingBytes(stateA, stateB)
    const before = frames.length ? frames[frames.length - 1].bytes : []
    frames.push({
      round,
      step,
      stateA,
      stateB,
      difference: xorBlocks(stateA, stateB),
      bits: bitDifference(stateA, stateB),
      bytes,
      added: bytes.filter((i) => !before.includes(i)),
      keyBits,
    })
  }
  push(0, 'Start', first.plaintext, second.plaintext)
  first.rounds.forEach((ra, r) => {
    const rb = second.rounds[r]
    ra.steps.forEach((s, i) => {
      const keyBits = s.step === 'AddRoundKey' ? bitDifference(ra.roundKey, rb.roundKey) : undefined
      push(r, s.step, s.state, rb.steps[i].state, keyBits)
    })
  })
  return frames
}

// ---------------------------------------------------------------------------
// Break-it lab: AES with one of its parts removed, to show why every part is needed
// ---------------------------------------------------------------------------

/** Which parts of AES to break. All false = real AES. */
export interface Weakening {
  /** Skip MixColumns in every round. */
  noMixColumns?: boolean
  /** Skip ShiftRows in every round. */
  noShiftRows?: boolean
  /** Replace the S-box with a linear one (see linearSBox). */
  linearSBox?: boolean
}

const rotl8 = (b: number, n: number) => ((b << n) | (b >> (8 - n))) & 0xff

/**
 * The AES S-box is "inverse in GF(2⁸), then an affine map". This keeps only the affine map
 * (b ⊕ rotl1 ⊕ rotl2 ⊕ rotl3 ⊕ rotl4 ⊕ 63), dropping the non-linear inverse: the bits are still shuffled,
 * but now S(a) ⊕ S(b) depends only on a ⊕ b.
 */
export const linearSBox = (b: number): number =>
  b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63

/**
 * Like encryptTrace(), but with parts of AES removed. The key schedule is the real one.
 * Removed operations are left out of `steps`, so a round may have fewer steps.
 */
export function encryptTraceWeakened(plaintext: Block, key: Block, w: Weakening): EncryptionTrace {
  if (plaintext.length !== 16) throw new Error(`AES block must be 16 bytes, got ${plaintext.length}`)
  const { roundKeys } = expandKey(key)
  const rounds: EncryptionTrace['rounds'] = []
  let state = plaintext.slice()
  for (let round = 0; round <= 10; round++) {
    const input = state
    const steps: EncryptionTrace['rounds'][number]['steps'] = []
    const record = (step: StepName, s: Block) => {
      steps.push({ step, state: s })
      state = s
    }
    if (round > 0) {
      record('SubBytes', w.linearSBox ? state.map(linearSBox) : subBytes(state))
      if (!w.noShiftRows) record('ShiftRows', shiftRows(state))
      if (round < 10 && !w.noMixColumns) record('MixColumns', mixColumns(state))
    }
    record('AddRoundKey', addRoundKey(state, roundKeys[round]))
    rounds.push({ round, roundKey: roundKeys[round], input, steps, state })
  }
  return { plaintext: plaintext.slice(), key: key.slice(), rounds, ciphertext: state }
}

/**
 * Applies the same input difference (dPlain to the data block, dKey to the key) to another
 * plaintext/key pair and returns the difference between the two ciphertexts. For real AES the result
 * changes from pair to pair; with a linear S-box it is always the same, so an attacker can predict it.
 */
export function outputDifference(plaintext: Block, key: Block, dPlain: Block, dKey: Block, w: Weakening): Block {
  const a = encryptTraceWeakened(plaintext, key, w).ciphertext
  const b = encryptTraceWeakened(xorBlocks(plaintext, dPlain), xorBlocks(key, dKey), w).ciphertext
  return xorBlocks(a, b)
}
