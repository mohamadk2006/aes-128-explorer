/**
 * Light / dark theme.
 *
 * The choice is saved in localStorage. Until the user picks one, the theme follows the system setting.
 * index.html runs the same logic before the first paint (so there is no flash of the wrong theme);
 * this module keeps it in sync afterwards.
 */
export type Theme = 'light' | 'dark'

const KEY = 'aes-theme'
const META: Record<Theme, string> = { light: '#eef2ff', dark: '#0e0f21' }

/** The saved choice, or null if the user never picked one (or storage is blocked). */
function saved(): Theme | null {
  try {
    const v = localStorage.getItem(KEY)
    return v === 'light' || v === 'dark' ? v : null
  } catch {
    return null
  }
}

const systemTheme = (): Theme => (window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')

export const initialTheme = (): Theme => saved() ?? systemTheme()

/** Applies the theme to the page (data-theme on <html> and the browser's theme colour). */
export function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', META[theme])
}

/** Remembers the user's choice. */
export function saveTheme(theme: Theme) {
  try {
    localStorage.setItem(KEY, theme)
  } catch {
    // Storage blocked (private mode): the theme still applies for this visit.
  }
}

/** True once the user picked a theme; until then the page follows the system. */
export const hasSavedTheme = () => saved() !== null
