/**
 * Inputs that survive switching pages.
 *
 * App remounts the page on every navigation, so plain useState would reset a page each time the
 * student leaves it. useStored works like useState but keeps the value in memory for the whole visit
 * (a reload still starts fresh). Two pages that use the same id share the value: all three parts use
 * SHARED_KEY, so a key typed on one page is already there on the others.
 */
import { useEffect, useState } from 'react'
import type { Dispatch, SetStateAction } from 'react'

const values = new Map<string, unknown>()

/** The id of the key used by every part. */
export const SHARED_KEY = 'shared:key'

/** The key every page starts with until the student changes it (FIPS-197 Appendix A/B). */
export const DEFAULT_KEY = '2b7e151628aed2a6abf7158809cf4f3c'

export function useStored<T>(id: string, initial: T | (() => T)): [T, Dispatch<SetStateAction<T>>] {
  const [value, setValue] = useState<T>(() =>
    values.has(id) ? (values.get(id) as T) : initial instanceof Function ? initial() : initial,
  )
  useEffect(() => {
    values.set(id, value)
  }, [id, value])
  return [value, setValue]
}

/** The shared key, the same on every page. */
export const useSharedKey = () => useStored(SHARED_KEY, DEFAULT_KEY)
