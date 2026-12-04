import { useEffect, useState } from 'react'
import type { Snippet } from '../types/domain'
import { useLocaleStore } from './locale'
import { localizeSnippet, preloadSnippetEn } from './snippetEn'

// Returns snippets with display fields localized for the active locale.
// EN maps are loaded lazily; while loading, the canonical (RU) snippets show.
export function useLocalizedSnippets(snippets: Snippet[]): Snippet[] {
  const locale = useLocaleStore((s) => s.locale)
  const [localized, setLocalized] = useState<Snippet[]>(snippets)

  useEffect(() => {
    if (locale === 'ru') return
    let active = true
    preloadSnippetEn(snippets).then(() =>
      Promise.all(snippets.map((s) => localizeSnippet(s, locale))),
    ).then((result) => {
      if (active) setLocalized(result)
    })
    return () => {
      active = false
    }
  }, [snippets, locale])

  return locale === 'ru' ? snippets : localized
}