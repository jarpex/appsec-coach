import { Search } from 'lucide-react'
import { useMemo, useState } from 'react'
import { CATEGORIES } from '../data/categories'
import { localizeCategory, useT } from '../i18n'
import type { CategoryId } from '../types/domain'

interface CategoryPickerProps {
  value: CategoryId | 'safe' | ''
  onChange: (value: CategoryId | 'safe' | '') => void
  disabled?: boolean
}

export function CategoryPicker({
  value,
  onChange,
  disabled = false,
}: CategoryPickerProps) {
  const { t, locale } = useT()
  const [query, setQuery] = useState('')

  const indexedCategories = useMemo(
    () =>
      CATEGORIES.map((cat, idx) => ({
        cat: localizeCategory(cat, locale),
        num: String(idx + 1).padStart(2, '0'),
      })),
    [locale],
  )

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return indexedCategories
    return indexedCategories.filter(
      ({ cat }) =>
        cat.shortName.toLowerCase().includes(q) ||
        cat.name.toLowerCase().includes(q) ||
        cat.typicalApis.some((api) => api.toLowerCase().includes(q)),
    )
  }, [indexedCategories, query])

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          type="button"
          disabled={disabled}
          aria-pressed={value === 'safe'}
          onClick={() => onChange(value === 'safe' ? '' : 'safe')}
          className={`border px-2.5 py-1 text-xs font-medium transition disabled:opacity-50 ${
            value === 'safe'
              ? 'border-mint bg-mint/10 text-mint'
              : 'border-line bg-surface text-muted hover:border-line-strong hover:text-fg'
          }`}
        >
          {value === 'safe' ? t.categoryPicker.safeSelected : t.categoryPicker.markSafe}
        </button>

        {value && !disabled && (
          <button
            type="button"
            onClick={() => onChange('')}
            className="text-[11px] text-dim underline decoration-line-strong underline-offset-4 hover:text-fg"
          >
            {t.common.reset}
          </button>
        )}
      </div>

      <div className="relative">
        <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-faint" />
        <input
          type="text"
          value={query}
          disabled={disabled}
          onChange={(e) => setQuery(e.target.value)}
          aria-label={t.categoryPicker.filterAria}
          placeholder={t.categoryPicker.filterPlaceholder}
          className="w-full border border-line bg-input py-1.5 pr-3 pl-8 text-xs text-fg placeholder:text-faint outline-none focus:border-accent disabled:opacity-50"
        />
      </div>

      <div
        role="listbox"
        aria-label={t.categoryPicker.listAria}
        className="max-h-48 overflow-y-auto border border-line bg-canvas divide-y divide-line-faint"
      >
        {filtered.length === 0 ? (
          <div className="px-3 py-4 text-center text-xs text-faint">
            {t.categoryPicker.nothingFound}
          </div>
        ) : (
          filtered.map(({ cat, num }) => {
            const active = value === cat.id
            return (
              <button
                key={cat.id}
                type="button"
                role="option"
                aria-selected={active}
                disabled={disabled}
                onClick={() => onChange(active ? '' : cat.id)}
                className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left text-xs transition disabled:cursor-not-allowed ${
                  active
                    ? 'border-l-2 border-l-accent bg-input text-accent'
                    : 'border-l-2 border-l-transparent text-muted hover:bg-surface hover:text-fg'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <span className="font-mono text-[11px] text-faint tabular-nums">
                    {num}
                  </span>
                  <span className="truncate font-medium">{cat.shortName}</span>
                </span>
                <span
                  className={`shrink-0 font-mono text-[10px] uppercase tracking-wider ${
                    cat.priorityTier === 'P0'
                      ? 'text-accent/90'
                      : cat.priorityTier === 'P1'
                        ? 'text-muted'
                        : 'text-faint'
                  }`}
                >
                  {cat.priorityTier}
                </span>
              </button>
            )
          })
        )}
      </div>
    </div>
  )
}
