import { useMemo } from 'react'
import { CATEGORY_EN, type CategoryEn } from './categoryEn'
import { en } from './en'
import { useLocaleStore, type Locale } from './locale'
import { ru, type Dict } from './ru'
import type { CategoryMeta } from '../data/categories'

const DICTS: Record<Locale, Dict> = { ru, en }

export function getDict(locale: Locale): Dict {
  return DICTS[locale]
}

// Returns a category with its display fields localized for the active locale.
// id / priorityTier stay canonical; only name/shortName/description/typicalApis swap.
export function localizeCategory(
  cat: CategoryMeta,
  locale: Locale,
): CategoryMeta {
  if (locale === 'ru') return cat
  const enCat: CategoryEn | undefined = CATEGORY_EN[cat.id]
  if (!enCat) return cat
  return {
    ...cat,
    name: enCat.name,
    shortName: enCat.shortName,
    description: enCat.description,
    typicalApis: enCat.typicalApis,
  }
}

// Returns the active dictionary and a bound `t` accessor. Components read
// `t('practice.checkAnswer')` etc.; the dictionary is memoized per locale.
export function useT() {
  const locale = useLocaleStore((s) => s.locale)
  const dict = useMemo(() => getDict(locale), [locale])
  return { t: dict, locale }
}

export type { Locale }
export { useLocaleStore }