import { describe, expect, it } from 'vitest'
import { cleanHex, hexProblem, parseBlock, toHex } from './hex'

describe('hex helpers', () => {
  it('parses a 128-bit value with or without spaces', () => {
    const b = parseBlock('2b7e1516 28aed2a6 abf71588 09cf4f3c')
    expect(b).toHaveLength(16)
    expect(toHex(b!)).toBe('2b7e151628aed2a6abf7158809cf4f3c')
  })

  it('rejects wrong length or non-hex characters', () => {
    expect(parseBlock('abc')).toBeNull()
    expect(parseBlock('zz7e151628aed2a6abf7158809cf4f3c')).toBeNull()
  })

  it('accepts values pasted from slides, C/Python arrays and other tools', () => {
    const want = '2b7e151628aed2a6abf7158809cf4f3c'
    const pasted = [
      '0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c',
      '{0x2B,0x7E,0x15,0x16,0x28,0xAE,0xD2,0xA6,0xAB,0xF7,0x15,0x88,0x09,0xCF,0x4F,0x3C}',
      '2b:7e:15:16:28:ae:d2:a6:ab:f7:15:88:09:cf:4f:3c',
      '2b-7e-15-16-28-ae-d2-a6\nab-f7-15-88-09-cf-4f-3c',
      '"\\x2b\\x7e\\x15\\x16\\x28\\xae\\xd2\\xa6\\xab\\xf7\\x15\\x88\\x09\\xcf\\x4f\\x3c"',
      '0x2b7e151628aed2a6abf7158809cf4f3c',
    ]
    for (const p of pasted) expect(toHex(parseBlock(p)!)).toBe(want)
    expect(cleanHex('2B 7E')).toBe('2b7e')
  })

  it('explains what is wrong with a hex value', () => {
    expect(hexProblem('2b7e151628aed2a6abf7158809cf4f3c')).toBeNull()
    expect(hexProblem('2b7e151628aed2a6abf7158809cf4f3')).toBe('31 of 32 hex digits: 1 missing.')
    expect(hexProblem('2b7e151628aed2a6abf7158809cf4f3c0')).toBe('33 hex digits: 1 too many (exactly 32 are needed).')
    expect(hexProblem('2b7eg5')).toBe('“g” at position 5 is not a hex digit. Use only 0–9 and a–f.')
    expect(hexProblem('')).toBe('Enter 32 hex digits.')
    expect(hexProblem('00'.repeat(16), true)).toBeNull()
    expect(hexProblem('00'.repeat(20), true)).toBe('40 hex digits: block 2 has 8 of 32, 24 missing.')
  })
})
