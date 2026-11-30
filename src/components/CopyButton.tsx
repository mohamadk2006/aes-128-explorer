import { useEffect, useState } from 'react'
import { copyText } from './clipboard'

/**
 * A "Copy" button that shows "Copied ✓" for a moment. Shared by all parts; use it next to any value
 * a student may want to paste elsewhere (a key, a ciphertext, a round state …).
 */
export function CopyButton({ text, label = 'Copy', what }: { text: string; label?: string; what?: string }) {
  const [state, setState] = useState<'idle' | 'done' | 'fail'>('idle')

  useEffect(() => {
    if (state === 'idle') return
    const id = window.setTimeout(() => setState('idle'), 1600)
    return () => window.clearTimeout(id)
  }, [state])

  return (
    <button
      type="button"
      className="copy-btn"
      data-state={state}
      disabled={!text}
      onClick={async () => setState((await copyText(text)) ? 'done' : 'fail')}
      aria-label={what ? `Copy ${what}` : undefined}
      title={what ? `Copy ${what}` : 'Copy to the clipboard'}
    >
      <span aria-live="polite">{state === 'done' ? 'Copied ✓' : state === 'fail' ? 'Copy failed' : label}</span>
    </button>
  )
}
