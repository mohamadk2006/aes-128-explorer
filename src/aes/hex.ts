import type { Block } from './types'

/** Two lowercase hex digits for one byte. */
export const hex2 = (b: number): string => b.toString(16).padStart(2, '0')

/** Bytes as one hex string, e.g. [0x2b, 0x7e] → "2b7e". */
export const toHex = (bytes: readonly number[]): string => bytes.map(hex2).join('')

/**
 * Parses exactly 32 hex digits into a 16-byte block. Spaces, 0x prefixes and separators are ignored (see cleanHex).
 * Returns null if the input is not a valid 128-bit value.
 */
export function parseBlock(text: string): Block | null {
  const digits = cleanHex(text)
  if (!/^[0-9a-f]{32}$/.test(digits)) return null
  const out: Block = []
  for (let i = 0; i < 32; i += 2) out.push(parseInt(digits.slice(i, i + 2), 16))
  return out
}

/** Characters that only separate hex digits, e.g. in `2b:7e`, `2b-7e`, `{0x2b, 0x7e}` or `"2b7e"`. */
const SEPARATOR = /[\s,;:.\-_|/{}[\]()'"`]/

/**
 * The hex digits of a pasted value, without prefixes and separators, so values copied from slides,
 * C/Python arrays or other tools work: `0x2b, 0x7e`, `\x2b\x7e`, `2b:7e`, `2B 7E` → `2b7e`.
 * Anything else (e.g. a `g`) is kept, so the caller can still reject it.
 */
export function cleanHex(text: string): string {
  return text
    .replace(/(0|\\)x/gi, '')
    .split('')
    .filter((c) => !SEPARATOR.test(c))
    .join('')
    .toLowerCase()
}

/**
 * Why a hex field is not valid, in plain words, or null if it is.
 * `multi` accepts one or more whole blocks of 32 hex digits instead of exactly one.
 */
export function hexProblem(text: string, multi = false): string | null {
  const digits = cleanHex(text)
  const bad = digits.search(/[^0-9a-f]/)
  if (bad >= 0) {
    // Point at the character in what the user typed (1-based), not in the cleaned string.
    const ch = digits[bad]
    const at = text.toLowerCase().indexOf(ch)
    return `“${text[at]}” at position ${at + 1} is not a hex digit. Use only 0–9 and a–f.`
  }
  const n = digits.length
  if (multi) {
    if (n === 0) return 'Enter at least one block of 32 hex digits.'
    const rest = n % 32
    if (rest === 0) return null
    const block = Math.ceil(n / 32)
    return `${n} hex digits: block ${block} has ${rest} of 32, ${32 - rest} missing.`
  }
  if (n === 32) return null
  if (n === 0) return 'Enter 32 hex digits.'
  return n < 32 ? `${n} of 32 hex digits: ${32 - n} missing.` : `${n} hex digits: ${n - 32} too many (exactly 32 are needed).`
}
