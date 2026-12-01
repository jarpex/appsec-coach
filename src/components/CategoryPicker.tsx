import { Search } from 'lucide-react'
import { useMemo, useState } from 'react'
import { CATEGORIES } from '../data/categories'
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
  const [query, setQuery] = useState('')

  const indexedCategories = useMemo(
    () => CATEGORIES.map((cat, idx) => ({ cat, num: String(idx + 1).padStart(2, '0') })),
    [],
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
              ? 'border-[#99FFE4] bg-[#99FFE4]/10 text-[#99FFE4]'
              : 'border-[#242424] bg-[#161616] text-[#A0A0A0] hover:border-[#343434] hover:text-[#FFFFFF]'
          }`}
        >
          {value === 'safe' ? '✓ Код безопасен (выбрано)' : 'Отметить как безопасный код'}
        </button>

        {value && !disabled && (
          <button
            type="button"
            onClick={() => onChange('')}
            className="text-[11px] text-[#7E7E7E] underline decoration-[#343434] underline-offset-4 hover:text-[#FFFFFF]"
          >
            Сбросить
          </button>
        )}
      </div>

      <div className="relative">
        <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#505050]" />
        <input
          type="text"
          value={query}
          disabled={disabled}
          onChange={(e) => setQuery(e.target.value)}
          aria-label="Фильтр по классу уязвимости или API"
          placeholder="Фильтр по классу или API (ssrf, gorm, jwt)…"
          className="w-full border border-[#242424] bg-[#1C1C1C] py-1.5 pr-3 pl-8 text-xs text-[#FFFFFF] placeholder:text-[#505050] outline-none focus:border-[#FFC799] disabled:opacity-50"
        />
      </div>

      <div
        role="listbox"
        aria-label="Список классов уязвимостей"
        className="max-h-48 overflow-y-auto border border-[#242424] bg-[#101010] divide-y divide-[#1D1D1D]"
      >
        {filtered.length === 0 ? (
          <div className="px-3 py-4 text-center text-xs text-[#505050]">
            Ничего не найдено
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
                    ? 'border-l-2 border-l-[#FFC799] bg-[#1C1C1C] text-[#FFC799]'
                    : 'border-l-2 border-l-transparent text-[#A0A0A0] hover:bg-[#161616] hover:text-[#FFFFFF]'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <span className="font-mono text-[11px] text-[#505050] tabular-nums">
                    {num}
                  </span>
                  <span className="truncate font-medium">{cat.shortName}</span>
                </span>
                <span
                  className={`shrink-0 font-mono text-[10px] uppercase tracking-wider ${
                    cat.priorityTier === 'P0'
                      ? 'text-[#FFC799]/90'
                      : cat.priorityTier === 'P1'
                        ? 'text-[#A0A0A0]'
                        : 'text-[#505050]'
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
