/** Helpers for the file input and the result panel of Part 1. */

/** The largest file the page accepts (about 5 seconds of work on a laptop). */
export const MAX_FILE = 10 * 1024 * 1024

export interface DataFile {
  name: string
  bytes: Uint8Array
}

/** The state of the whole-file job. */
export type FileJob =
  | { status: 'working'; progress: number }
  | { status: 'done'; name: string; bytes: Uint8Array; text: string | null }
  | { status: 'error'; message: string }

export const formatSize = (n: number): string =>
  n < 1024 ? `${n} byte${n === 1 ? '' : 's'}` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(2)} MB`

/** Saves bytes or text as a file through the browser's normal download. */
export function download(name: string, data: Uint8Array | string, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([data as BlobPart], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.append(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 2000)
}
