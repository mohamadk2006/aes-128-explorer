import { describe, expect, it } from 'vitest'
import { HEADER_SIZE, cipherLengthProblem, cryptBytes, cryptBytesAsync, makeHeader, padBytes, readHeader, unpadBytes } from './files'
import { parseBlock, toHex } from './hex'
import { runBlocks } from './modes'
import { parseHexBlocks } from './blocks'

const key = parseBlock('2b7e151628aed2a6abf7158809cf4f3c')!
const iv = parseBlock('000102030405060708090a0b0c0d0e0f')!
const bytes = (s: string) => new TextEncoder().encode(s)
const hex = (u: Uint8Array) => toHex(Array.from(u))
const MSG = 'Hello, AES file! This is 40 bytes long..'

describe('file encryption', () => {
  it('matches OpenSSL (aes-128-ecb and aes-128-cbc, PKCS#7)', () => {
    // printf '<MSG>' | openssl enc -aes-128-ecb -K 2b7e… | xxd -p
    expect(hex(cryptBytes(bytes(MSG), key, 'encrypt', 'ECB', iv))).toBe(
      'bd2a5cf22a998260b81451ede842595bb5a5b45603bafaa8f4ffcc52cfc586445e820fb822449c4a35db758d7fd6a975',
    )
    expect(hex(cryptBytes(bytes(MSG), key, 'encrypt', 'CBC', iv))).toBe(
      '13e2c469bbb188ea21bb3eca443d3c4ef05c15265311cc071f89a521fd2422d769995f339f76cfbfc3a72a56302a1dd7',
    )
    // An empty file is one block of padding.
    expect(hex(cryptBytes(new Uint8Array(0), key, 'encrypt', 'ECB', iv))).toBe('a254be88e037ddd9d79fb6411c3f9df8')
  })

  it('gives the same bytes as the step-by-step view (runBlocks)', () => {
    const plain = padBytes(bytes(MSG))
    const blocks = parseHexBlocks(hex(plain))!
    for (const chain of ['ECB', 'CBC'] as const) {
      const viaTraces = runBlocks(blocks, key, 'encrypt', chain, iv).flatMap((r) => r.output)
      expect(hex(cryptBytes(bytes(MSG), key, 'encrypt', chain, iv))).toBe(toHex(viaTraces))
    }
  })

  it('decrypts back to the original bytes, including binary data', () => {
    const data = Uint8Array.from({ length: 1000 }, (_, i) => (i * 37 + 11) & 0xff)
    for (const chain of ['ECB', 'CBC'] as const) {
      const enc = cryptBytes(data, key, 'encrypt', chain, iv)
      expect(enc.length).toBe(1008)
      expect(unpadBytes(cryptBytes(enc, key, 'decrypt', chain, iv))).toEqual(data)
    }
  })

  it('reports a wrong key as invalid padding', () => {
    const enc = cryptBytes(bytes(MSG), key, 'encrypt', 'CBC', iv)
    const wrong = parseBlock('000102030405060708090a0b0c0d0e0f')!
    expect(unpadBytes(cryptBytes(enc, wrong, 'decrypt', 'CBC', iv))).toBeNull()
  })

  it('rejects data that is not whole blocks', () => {
    expect(cipherLengthProblem(0)).toMatch(/empty/)
    expect(cipherLengthProblem(17)).toMatch(/not a whole number/)
    expect(cipherLengthProblem(32)).toBeNull()
    expect(() => cryptBytes(new Uint8Array(17), key, 'decrypt', 'ECB', iv)).toThrow(/16-byte blocks/)
  })

  it('writes and reads the header', () => {
    const h = makeHeader({ chain: 'CBC', iv })
    expect(h.length).toBe(HEADER_SIZE)
    expect(readHeader(h)).toEqual({ chain: 'CBC', iv })
    expect(readHeader(makeHeader({ chain: 'ECB', iv }))?.chain).toBe('ECB')
    expect(readHeader(bytes('not a header, just some text....'))).toBeNull()
  })

  it('works in chunks with progress', async () => {
    const data = new Uint8Array(70000)
    const seen: number[] = []
    const out = await cryptBytesAsync(data, key, 'encrypt', 'CBC', iv, (p) => seen.push(p), new AbortController().signal)
    expect(out).toEqual(cryptBytes(data, key, 'encrypt', 'CBC', iv))
    expect(seen.at(-1)).toBe(1)
    expect(seen.length).toBeGreaterThan(2)
  })
})
