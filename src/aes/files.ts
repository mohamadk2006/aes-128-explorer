/**
 * Encrypting and decrypting whole files (any bytes), with ECB or CBC and PKCS#7 padding.
 *
 * The step-by-step view only needs a few blocks, but a file can have hundreds of thousands, so this
 * module skips the traces: it expands the key once and runs the same round functions directly.
 * The output is the same as OpenSSL's `openssl enc -aes-128-ecb|cbc -K <key> [-iv <iv>]`.
 *
 * Encrypted files start with a 32-byte header so they can be decrypted later without retyping the
 * mode and the IV (the IV is not secret; only the key is):
 *
 *   bytes 0–3   "AESX"          bytes 4   version (1)      byte 5   mode: 0 = ECB, 1 = CBC
 *   bytes 6–15  reserved (0)    bytes 16–31  the IV (zeros for ECB)
 *
 * A file without this header is treated as raw ciphertext (e.g. from OpenSSL) and decrypted with
 * the mode and IV chosen on the page.
 */
import { addRoundKey, mixColumns, shiftRows, subBytes } from './cipher'
import { invMixColumns, invShiftRows, invSubBytes } from './decipher'
import { expandKey } from './keyExpansion'
import type { ChainMode } from './modes'
import type { Block, Mode } from './types'

const BLOCK = 16
const MAGIC = [0x41, 0x45, 0x53, 0x58] // "AESX"
export const HEADER_SIZE = 32

/** The mode and IV stored at the start of an encrypted file. */
export interface FileHeader {
  chain: ChainMode
  iv: Block
}

export function makeHeader({ chain, iv }: FileHeader): Uint8Array {
  const h = new Uint8Array(HEADER_SIZE)
  h.set(MAGIC, 0)
  h[4] = 1
  h[5] = chain === 'CBC' ? 1 : 0
  if (chain === 'CBC') h.set(iv, 16)
  return h
}

/** Reads the header, or returns null when the file does not start with one. */
export function readHeader(bytes: Uint8Array): FileHeader | null {
  if (bytes.length < HEADER_SIZE || MAGIC.some((m, i) => bytes[i] !== m) || bytes[4] !== 1 || bytes[5] > 1) return null
  return { chain: bytes[5] === 1 ? 'CBC' : 'ECB', iv: Array.from(bytes.subarray(16, 32)) }
}

/** PKCS#7: adds n bytes of value n (1–16) so the length is a multiple of 16. */
export function padBytes(bytes: Uint8Array): Uint8Array {
  const n = BLOCK - (bytes.length % BLOCK)
  const out = new Uint8Array(bytes.length + n)
  out.set(bytes)
  out.fill(n, bytes.length)
  return out
}

/** Removes PKCS#7 padding, or returns null when it is not valid (usually a wrong key, IV or mode). */
export function unpadBytes(bytes: Uint8Array): Uint8Array | null {
  if (bytes.length === 0 || bytes.length % BLOCK) return null
  const n = bytes[bytes.length - 1]
  if (n < 1 || n > BLOCK) return null
  for (let i = bytes.length - n; i < bytes.length; i++) if (bytes[i] !== n) return null
  return bytes.slice(0, bytes.length - n)
}

/** Why bytes cannot be decrypted as AES ciphertext, or null if their length is fine. */
export function cipherLengthProblem(length: number): string | null {
  if (length === 0) return 'The file is empty, so there is nothing to decrypt.'
  if (length % BLOCK)
    return `${length.toLocaleString()} bytes is not a whole number of 16-byte blocks, so this is not AES ciphertext (or the file was cut).`
  return null
}

function encryptBlock(block: Block, roundKeys: Block[]): Block {
  let s = addRoundKey(block, roundKeys[0])
  for (let r = 1; r <= 10; r++) {
    s = shiftRows(subBytes(s))
    if (r < 10) s = mixColumns(s)
    s = addRoundKey(s, roundKeys[r])
  }
  return s
}

function decryptBlock(block: Block, roundKeys: Block[]): Block {
  let s = addRoundKey(block, roundKeys[10])
  for (let r = 1; r <= 10; r++) {
    s = addRoundKey(invSubBytes(invShiftRows(s)), roundKeys[10 - r])
    if (r < 10) s = invMixColumns(s)
  }
  return s
}

/** One job: encrypt (padded) or decrypt (still padded) a byte array, a chunk of blocks at a time. */
function* crypt(data: Uint8Array, key: Block, mode: Mode, chain: ChainMode, iv: Block, chunk: number) {
  const { roundKeys } = expandKey(key)
  const input = mode === 'encrypt' ? padBytes(data) : data
  const problem = mode === 'decrypt' ? cipherLengthProblem(input.length) : null
  if (problem) throw new Error(problem)
  const out = new Uint8Array(input.length)
  const blocks = input.length / BLOCK
  let prev = iv
  for (let i = 0; i < blocks; i++) {
    const inBlock = Array.from(input.subarray(i * BLOCK, (i + 1) * BLOCK))
    let outBlock: Block
    if (mode === 'encrypt') {
      outBlock = encryptBlock(chain === 'CBC' ? inBlock.map((b, k) => b ^ prev[k]) : inBlock, roundKeys)
      prev = outBlock
    } else {
      const plain = decryptBlock(inBlock, roundKeys)
      outBlock = chain === 'CBC' ? plain.map((b, k) => b ^ prev[k]) : plain
      prev = inBlock
    }
    out.set(outBlock, i * BLOCK)
    if ((i + 1) % chunk === 0) yield (i + 1) / blocks
  }
  return out
}

/** Encrypts (adding padding) or decrypts (leaving the padding, see unpadBytes) in one go. */
export function cryptBytes(data: Uint8Array, key: Block, mode: Mode, chain: ChainMode, iv: Block): Uint8Array {
  const job = crypt(data, key, mode, chain, iv, Infinity)
  let step = job.next()
  while (!step.done) step = job.next()
  return step.value
}

/**
 * Same as cryptBytes, but gives the page a chance to repaint between chunks, reports progress (0–1)
 * and stops when the signal is aborted (the student changed the key or picked another file).
 */
export async function cryptBytesAsync(
  data: Uint8Array,
  key: Block,
  mode: Mode,
  chain: ChainMode,
  iv: Block,
  onProgress: (done: number) => void,
  signal: AbortSignal,
): Promise<Uint8Array> {
  const job = crypt(data, key, mode, chain, iv, 2048)
  let step = job.next()
  while (!step.done) {
    onProgress(step.value)
    await new Promise((r) => setTimeout(r, 0))
    if (signal.aborted) throw new DOMException('Cancelled', 'AbortError')
    step = job.next()
  }
  onProgress(1)
  return step.value
}
