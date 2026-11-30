/**
 * Part 1 – the result of the encryption or decryption, shown right under the inputs so nobody has to
 * look for it, with the quick actions next to it:
 *   Copy · Download · "Decrypt it" / "Encrypt it again" (switches mode and uses the result as input).
 * The same actions are in a menu that opens on right-click (or Shift+F10 / the ⋯ button, for keyboard
 * and touch users).
 *
 * Also the file picker (FileDrop) used when the data is a file instead of typed text or hex.
 */
import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import type { KeyboardEvent as ReactKeyboardEvent, ReactNode } from 'react'
import { toHex } from '../../aes/hex'
import type { ChainMode } from '../../aes/modes'
import type { Mode } from '../../aes/types'
import { copyText } from '../../components/clipboard'
import { Icon } from '../../components/Icon'
import type { IconName } from '../../components/Icon'
import { MAX_FILE, download, formatSize } from './fileUtils'
import type { DataFile, FileJob } from './fileUtils'

/** Hex split into 16-byte blocks so long results stay readable. */
const blockHex = (bytes: ArrayLike<number>, max = Infinity): string[] => {
  const out: string[] = []
  for (let i = 0; i < bytes.length && out.length < max; i += 16) out.push(toHex(Array.from(Array.prototype.slice.call(bytes, i, i + 16) as number[])))
  return out
}

interface Action {
  id: string
  label: string
  icon: IconName
  run: () => void | Promise<void>
  primary?: boolean
  /** Only in the menu, not as a button. */
  menuOnly?: boolean
}

// ---------------------------------------------------------------------------
// The panel
// ---------------------------------------------------------------------------

export function ResultPanel({
  mode,
  chain,
  typed,
  file,
  job,
  onFlip,
  onDownloadTyped,
}: {
  mode: Mode
  chain: ChainMode
  /** Typed data: all output bytes, and (decrypting) the recovered text if it is valid padded UTF-8. */
  typed: { bytes: number[]; text: string | null; blocks: number } | null
  file: DataFile | null
  job: FileJob | null
  /** Switch Encrypt ↔ Decrypt, using this result as the new input. */
  onFlip: () => void
  /** Download typed ciphertext as an .aes file (with the header), so it can be uploaded again. */
  onDownloadTyped: () => void
}) {
  const decrypting = mode === 'decrypt'
  const [show, setShow] = useState<'text' | 'hex'>('text')
  const [status, setStatus] = useState('')
  const [menu, setMenu] = useState<{ x: number; y: number } | null>(null)
  const valueRef = useRef<HTMLDivElement>(null)
  const moreRef = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    if (!status) return
    const id = window.setTimeout(() => setStatus(''), 2200)
    return () => window.clearTimeout(id)
  }, [status])

  const say = (s: string) => setStatus(s)
  const copy = async (text: string, what: string) => say((await copyText(text)) ? `Copied the ${what} ✓` : 'Copy failed: select the text and copy it by hand.')
  const flipLabel = decrypting ? 'Encrypt it again' : 'Decrypt it'

  // ----- What to show and which actions apply -----
  let title: string
  let icon: IconName
  let meta: ReactNode
  let body: ReactNode
  let actions: Action[] = []

  if (file) {
    title = decrypting ? 'Decrypted file' : 'Encrypted file'
    icon = 'file'
    if (!job || job.status === 'working') {
      const pct = Math.round((job?.progress ?? 0) * 100)
      meta = `${decrypting ? 'Decrypting' : 'Encrypting'} ${file.name} (${formatSize(file.bytes.length)}) · ${chain}`
      body = (
        <div className="rd-progress" role="progressbar" aria-label={`${decrypting ? 'Decrypting' : 'Encrypting'} the file`} aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
          <span style={{ width: `${pct}%` }} />
          <b>{pct}%</b>
        </div>
      )
    } else if (job.status === 'error') {
      meta = file.name
      body = (
        <p className="rd-result-error" role="alert">
          {job.message}
        </p>
      )
    } else {
      const blocks = (job.bytes.length - 32) / 16
      meta = (
        <>
          <b>{job.name}</b> · {formatSize(job.bytes.length)}
          {!decrypting && ` · ${blocks.toLocaleString()} blocks + 32-byte header`} · {chain}
        </>
      )
      const preview = decrypting ? job.bytes : job.bytes.subarray(32)
      body =
        decrypting && job.text !== null ? (
          <p className="rd-result-text">{job.text.length > 600 ? `${job.text.slice(0, 600)}…` : job.text}</p>
        ) : (
          <code className="rd-result-hex">
            {blockHex(preview, 4).map((b, i) => (
              <span key={i}>{b}</span>
            ))}
            {preview.length > 64 && <span className="rd-muted">… {formatSize(preview.length - 64)} more</span>}
          </code>
        )
      const done = job
      actions = [
        { id: 'save', label: `Download ${done.name}`, icon: 'download', primary: true, run: () => (download(done.name, done.bytes), say(`Saved ${done.name} ✓`)) },
        { id: 'flip', label: flipLabel, icon: 'swap', run: onFlip },
        ...(done.text !== null && decrypting ? [{ id: 'copy-text', label: 'Copy text', icon: 'copy' as const, menuOnly: true, run: () => copy(done.text!, 'text') }] : []),
      ]
    }
  } else if (typed) {
    const hex = toHex(typed.bytes)
    const hasText = decrypting && typed.text !== null
    const asText = hasText && show === 'text'
    title = decrypting ? 'Plaintext' : 'Ciphertext'
    icon = decrypting ? 'unlock' : 'lock'
    meta = (
      <>
        {typed.bytes.length} bytes · {typed.blocks} block{typed.blocks === 1 ? '' : 's'} · {chain}
        {decrypting && !hasText && ' · not padded UTF-8 text, so it is shown as hex'}
      </>
    )
    body = asText ? (
      <p className="rd-result-text">“{typed.text}”</p>
    ) : (
      <code className="rd-result-hex">
        {blockHex(typed.bytes).map((b, i) => (
          <span key={i}>{b}</span>
        ))}
      </code>
    )
    actions = [
      { id: 'flip', label: flipLabel, icon: 'swap', primary: true, run: onFlip },
      asText
        ? { id: 'copy', label: 'Copy', icon: 'copy', run: () => copy(typed.text!, 'text') }
        : { id: 'copy', label: 'Copy', icon: 'copy', run: () => copy(hex, 'hex') },
      decrypting
        ? hasText
          ? { id: 'save', label: 'Download .txt', icon: 'download', run: () => (download('plaintext.txt', typed.text!, 'text/plain'), say('Saved plaintext.txt ✓')) }
          : { id: 'save', label: 'Download .bin', icon: 'download', run: () => (download('plaintext.bin', Uint8Array.from(typed.bytes)), say('Saved plaintext.bin ✓')) }
        : { id: 'save', label: 'Download .aes', icon: 'download', run: () => (onDownloadTyped(), say('Saved ciphertext.aes ✓ (upload it under Decrypt → File)')) },
      ...(asText ? [{ id: 'copy-hex', label: 'Copy as hex', icon: 'copy' as const, menuOnly: true, run: () => copy(hex, 'hex') }] : []),
      ...(!decrypting
        ? [{ id: 'save-hex', label: 'Download as hex (.txt)', icon: 'download' as const, menuOnly: true, run: () => (download('ciphertext-hex.txt', hex, 'text/plain'), say('Saved ciphertext-hex.txt ✓')) }]
        : []),
    ]
  } else {
    return null
  }

  const buttons = actions.filter((a) => !a.menuOnly)
  const openMenuAt = (x: number, y: number) => actions.length && setMenu({ x, y })

  return (
    <section className="rd-result" data-mode={mode} aria-labelledby="rd-result-title">
      <div className="rd-result-head">
        <span className="rd-result-icon">
          <Icon name={icon} size={22} />
        </span>
        <div>
          <h2 id="rd-result-title">{title}</h2>
          <p className="rd-result-meta">{meta}</p>
        </div>
        {decrypting && typed?.text != null && !file && (
          <div className="rd-mode rd-format" role="group" aria-label="Show the plaintext as">
            <button type="button" aria-pressed={show === 'text'} onClick={() => setShow('text')}>Text</button>
            <button type="button" aria-pressed={show === 'hex'} onClick={() => setShow('hex')}>Hex</button>
          </div>
        )}
      </div>

      <div
        ref={valueRef}
        className="rd-result-value"
        tabIndex={actions.length ? 0 : undefined}
        aria-label={actions.length ? `${title}. Press Shift+F10 for actions.` : undefined}
        onContextMenu={(e) => {
          if (!actions.length) return
          // Keep the browser menu when text is selected, so "Copy" of a part still works.
          if (String(window.getSelection() ?? '').length > 0) return
          e.preventDefault()
          if (e.clientX === 0 && e.clientY === 0) {
            const r = e.currentTarget.getBoundingClientRect()
            openMenuAt(r.left + 16, r.bottom - 8)
          } else openMenuAt(e.clientX, e.clientY)
        }}
      >
        {/* key: replays the short "new result" animation each time the result changes */}
        <div key={file ? `${file.name}:${job?.status}` : typed ? toHex(typed.bytes) + show : ''} className="rd-result-in">
          {body}
        </div>
      </div>

      {buttons.length > 0 && (
        <div className="rd-result-actions">
          {buttons.map((a) => (
            <button key={a.id} type="button" className={a.primary ? 'rd-primary' : undefined} onClick={() => void a.run()}>
              <Icon name={a.icon} />
              {a.label}
            </button>
          ))}
          <button
            ref={moreRef}
            type="button"
            className="rd-result-more"
            aria-haspopup="menu"
            aria-expanded={!!menu}
            aria-label="More actions"
            title="More actions"
            onClick={() => {
              const r = moreRef.current!.getBoundingClientRect()
              openMenuAt(r.left, r.bottom + 6)
            }}
          >
            <Icon name="more" size={22} />
          </button>
          <span className="rd-result-tip">Tip: right-click the result for these actions.</span>
        </div>
      )}
      <p className="rd-result-status" role="status">
        {status}
      </p>

      {menu && (
        <ResultMenu
          x={menu.x}
          y={menu.y}
          label={`${title} actions`}
          items={actions}
          onClose={(refocus) => {
            setMenu(null)
            if (refocus) valueRef.current?.focus()
          }}
        />
      )}
    </section>
  )
}

// ---------------------------------------------------------------------------
// The right-click menu
// ---------------------------------------------------------------------------

function ResultMenu({ x, y, label, items, onClose }: { x: number; y: number; label: string; items: Action[]; onClose: (refocus: boolean) => void }) {
  const ref = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState({ x, y })

  // Keep the menu inside the window, then focus its first item.
  useLayoutEffect(() => {
    const el = ref.current!
    const r = el.getBoundingClientRect()
    setPos({ x: Math.max(8, Math.min(x, window.innerWidth - r.width - 8)), y: Math.max(8, Math.min(y, window.innerHeight - r.height - 8)) })
    el.querySelector<HTMLButtonElement>('button')?.focus()
  }, [x, y])

  // Close on a click elsewhere, scrolling or resizing.
  useEffect(() => {
    const away = (e: PointerEvent) => !ref.current?.contains(e.target as Node) && onClose(false)
    const close = () => onClose(false)
    document.addEventListener('pointerdown', away)
    window.addEventListener('scroll', close, true)
    window.addEventListener('resize', close)
    return () => {
      document.removeEventListener('pointerdown', away)
      window.removeEventListener('scroll', close, true)
      window.removeEventListener('resize', close)
    }
  }, [onClose])

  const onKey = (e: ReactKeyboardEvent) => {
    const all = Array.from(ref.current!.querySelectorAll<HTMLButtonElement>('button'))
    const i = all.indexOf(document.activeElement as HTMLButtonElement)
    const go = (n: number) => all[(n + all.length) % all.length]?.focus()
    if (e.key === 'ArrowDown') go(i + 1)
    else if (e.key === 'ArrowUp') go(i - 1)
    else if (e.key === 'Home') go(0)
    else if (e.key === 'End') go(all.length - 1)
    else if (e.key === 'Escape') onClose(true)
    else if (e.key === 'Tab') onClose(false)
    else return
    if (e.key !== 'Tab') e.preventDefault()
  }

  // In <body>: the page's entrance animation leaves a transform that would trap position: fixed.
  return createPortal(
    <div ref={ref} className="rd-menu" role="menu" aria-label={label} style={{ left: pos.x, top: pos.y }} onKeyDown={onKey}>
      {items.map((a) => (
        <button
          key={a.id}
          type="button"
          role="menuitem"
          tabIndex={-1}
          onClick={() => {
            onClose(true)
            void a.run()
          }}
        >
          <Icon name={a.icon} />
          {a.label}
        </button>
      ))}
    </div>,
    document.body,
  )
}

// ---------------------------------------------------------------------------
// Choosing a file
// ---------------------------------------------------------------------------

export function FileDrop({ mode, file, onFile }: { mode: Mode; file: DataFile | null; onFile: (f: DataFile | null) => void }) {
  const [over, setOver] = useState(false)
  const [problem, setProblem] = useState<string | null>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const decrypting = mode === 'decrypt'

  const take = async (f: File | undefined) => {
    if (!f) return
    if (f.size > MAX_FILE) {
      setProblem(`${f.name} is ${formatSize(f.size)}. The limit is ${formatSize(MAX_FILE)}, since everything runs in your browser.`)
      return
    }
    setProblem(null)
    onFile({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) })
  }

  return (
    <div className="rd-file">
      <label
        className={`rd-drop${over ? ' over' : ''}${file ? ' has' : ''}`}
        onDragOver={(e) => {
          e.preventDefault()
          setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault()
          setOver(false)
          void take(e.dataTransfer.files[0])
        }}
      >
        <input
          ref={inputRef}
          id="rd-data"
          type="file"
          className="sr-only"
          aria-describedby="rd-file-help"
          onChange={(e) => {
            void take(e.target.files?.[0])
            e.target.value = '' // so choosing the same file again still works
          }}
        />
        <Icon name={file ? 'file' : 'upload'} size={28} />
        {file ? (
          <span>
            <b>{file.name}</b>
            <small>
              {formatSize(file.bytes.length)} · drop another file or click to change
            </small>
          </span>
        ) : (
          <span>
            <b>{decrypting ? 'Drop an encrypted file here' : 'Drop any file here'}</b>
            <small>or click to choose one · up to {formatSize(MAX_FILE)}</small>
          </span>
        )}
      </label>
      {file && (
        <button type="button" className="rd-file-clear" onClick={() => onFile(null)} aria-label={`Remove ${file.name}`}>
          <Icon name="x" /> Remove
        </button>
      )}
      <small id="rd-file-help" className={problem ? 'rd-error' : 'rd-muted'} role={problem ? 'alert' : undefined}>
        {problem ??
          (decrypting
            ? 'A .aes file from this page carries its mode and IV; for raw ciphertext (e.g. from OpenSSL) set the mode and IV below. The file never leaves your browser.'
            : 'The file is padded (PKCS#7), encrypted with the key and mode below and saved as .aes. The file never leaves your browser.')}
      </small>
    </div>
  )
}
