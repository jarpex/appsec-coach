// English localization for snippet display fields, keyed by snippet id.
// Only translatable fields live here; code / fixCode / tags / id stay canonical.
import type { Snippet } from '../types/domain'

export type SnippetEnFields = Pick<Snippet, 'title' | 'hints'> & {
  explanation: Omit<Snippet['explanation'], 'fixCode'>
}

export type SnippetEnMap = Record<string, SnippetEnFields>

// Registry of per-category EN maps, loaded lazily by localizeSnippet.
// Only categories with a translated file present are listed; the rest fall back
// to the canonical (Russian) snippet until their translation lands.
const loaders: Record<string, () => Promise<{ default: SnippetEnMap }>> = {
  idor: () => import('./en/idor'),
  ssrf: () => import('./en/ssrf'),
  sqli: () => import('./en/sqli'),
  'race-condition': () => import('./en/race'),
  'path-traversal': () => import('./en/pathTraversal'),
  'command-injection': () => import('./en/commandInjection'),
  deserialization: () => import('./en/deserialization'),
  xss: () => import('./en/xss'),
  xxe: () => import('./en/xxe'),
  ssti: () => import('./en/ssti'),
  'jwt-session': () => import('./en/jwtSession'),
  'open-redirect': () => import('./en/openRedirect'),
  'prototype-pollution': () => import('./en/prototypePollution'),
  redos: () => import('./en/redos'),
  'mass-assignment': () => import('./en/massAssignment'),
  'integer-overflow': () => import('./en/integerOverflow'),
  'weak-crypto': () => import('./en/weakCrypto'),
  bfla: () => import('./en/bfla'),
  'unsafe-ffi': () => import('./en/unsafeFfi'),
  'prompt-injection': () => import('./en/promptInjection'),
  'ml-security': () => import('./en/mlSecurity'),
  'nosql-storage': () => import('./en/nosqlStorage'),
  'file-upload-media': () => import('./en/fileUploadMedia'),
  'cors-secrets-reliability': () => import('./en/corsSecretsReliability'),
}

const AVAILABLE = new Set(Object.keys(loaders))

const cache = new Map<string, SnippetEnMap>()
const inflight = new Map<string, Promise<SnippetEnMap>>()

async function loadCategory(category: string): Promise<SnippetEnMap> {
  if (!AVAILABLE.has(category)) return {}
  const cached = cache.get(category)
  if (cached) return cached
  const pending = inflight.get(category)
  if (pending) return pending
  const loader = loaders[category]
  if (!loader) return {}
  const promise = loader()
    .then((m) => {
      cache.set(category, m.default)
      inflight.delete(category)
      return m.default
    })
    .catch(() => {
      inflight.delete(category)
      return {}
    })
  inflight.set(category, promise)
  return promise
}

// Preload the EN maps for a set of snippets (e.g. the active tab's pool).
export async function preloadSnippetEn(snippets: Snippet[]): Promise<void> {
  const categories = new Set(snippets.map((s) => s.category))
  await Promise.all([...categories].map((c) => loadCategory(c)))
}

// Merge EN display fields into a snippet for the given locale. Falls back to
// the canonical (Russian) snippet when no EN entry exists yet.
export async function localizeSnippet(
  snippet: Snippet,
  locale: 'ru' | 'en',
): Promise<Snippet> {
  if (locale === 'ru') return snippet
  const map = await loadCategory(snippet.category)
  const en = map[snippet.id]
  if (!en) return snippet
  return {
    ...snippet,
    title: en.title,
    hints: en.hints,
    explanation: {
      ...snippet.explanation,
      rootCause: en.explanation.rootCause,
      exploitation: en.explanation.exploitation,
      fixNotes: en.explanation.fixNotes,
      interviewChecklist: en.explanation.interviewChecklist,
    },
  }
}