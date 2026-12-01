import { Check, Copy } from 'lucide-react'
import { useMemo, useState } from 'react'
import { CATEGORIES, LANGUAGES, type CategoryMeta } from '../data/categories'
import { isDueForReview } from '../lib/srs'
import { useAppStore } from '../store/useAppStore'
import type { CategoryId, LanguageId, Snippet } from '../types/domain'

interface DashboardViewProps {
  snippets: Snippet[]
  onStartPractice: (category?: CategoryId | 'all') => void
  onStartMock: () => void
}

type RegistryFilter = 'all' | 'p0-track' | 'p1-track' | 'p2-track'

interface RegistryRow {
  num: string
  cat: CategoryMeta
  catSnippets: Snippet[]
  catMastered: number
  langsPresent: LanguageId[]
}

function formatRegistryForCopy(rows: RegistryRow[]): string {
  const header = `Реестр тем AppSec (${rows.length}):`
  const lines = rows.map(({ num, cat, catSnippets, catMastered }) => {
    const langCounts = new Map<LanguageId, number>()
    for (const s of catSnippets) {
      langCounts.set(s.language, (langCounts.get(s.language) ?? 0) + 1)
    }
    const langsSummary =
      langCounts.size > 0
        ? Array.from(langCounts.entries())
            .map(([lang, count]) => `${LANGUAGES[lang].label} (${count})`)
            .join(', ')
        : 'нет сниппетов'

    const pct =
      catSnippets.length > 0
        ? ` (${Math.round((catMastered / catSnippets.length) * 100)}%)`
        : ''

    return [
      `${num}. [${cat.priorityTier}] ${cat.name} (${cat.shortName})`,
      `   Описание: ${cat.description}`,
      `   Паттерны и API: ${cat.typicalApis.join(', ')}`,
      `   Языки: ${langsSummary}`,
      `   Покрытие: ${catMastered} / ${catSnippets.length}${pct}`,
    ].join('\n')
  })

  return `${header}\n\n${lines.join('\n\n')}`
}

export function DashboardView({
  snippets,
  onStartPractice,
  onStartMock,
}: DashboardViewProps) {
  const progress = useAppStore((s) => s.progress)
  const mockHistory = useAppStore((s) => s.mockHistory)
  const [filter, setFilter] = useState<RegistryFilter>('all')
  const [copied, setCopied] = useState(false)

  const totalSnippets = snippets.length
  const coveredCategories = new Set(snippets.map((s) => s.category)).size
  const dueCount = snippets.filter((s) => isDueForReview(progress[s.id])).length
  const masteredCount = snippets.filter(
    (s) => progress[s.id]?.lastRating === 'confident',
  ).length
  const masteredPct =
    totalSnippets > 0 ? Math.round((masteredCount / totalSnippets) * 100) : 0

  const rows = useMemo(() => {
    return CATEGORIES.map((cat, idx) => {
      const catSnippets = snippets.filter((s) => s.category === cat.id)
      const catMastered = catSnippets.filter(
        (s) => progress[s.id]?.lastRating === 'confident',
      ).length
      const langsPresent = Array.from(new Set(catSnippets.map((s) => s.language)))
      return {
        num: String(idx + 1).padStart(2, '0'),
        cat,
        catSnippets,
        catMastered,
        langsPresent,
      }
    }).filter((row) => {
      if (filter === 'p0-track') return row.cat.priorityTier === 'P0'
      if (filter === 'p1-track') return row.cat.priorityTier === 'P1'
      if (filter === 'p2-track') return row.cat.priorityTier === 'P2'
      return true
    })
  }, [snippets, progress, filter])

  return (
    <div>
      {/* 4-column Architectural KPI Strip */}
      <div className="grid grid-cols-2 border-b border-[#242424] divide-x divide-y divide-[#242424] lg:grid-cols-4 lg:divide-y-0">
        <div className="p-5">
          <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
            01 · База сниппетов
          </div>
          <div className="mt-2 font-mono text-3xl font-semibold text-[#FFFFFF] tabular-nums">
            {totalSnippets}
          </div>
          <div className="mt-1 text-xs text-[#7E7E7E] tabular-nums">
            Покрыто {coveredCategories} из {CATEGORIES.length} тем
          </div>
        </div>

        <div className="p-5">
          <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
            02 · К повторению
          </div>
          <div className="mt-2 font-mono text-3xl font-semibold text-[#FFC799] tabular-nums">
            {dueCount}
          </div>
          <div className="mt-1 text-xs text-[#7E7E7E]">
            Очередь SRS на сегодня
          </div>
        </div>

        <div className="p-5">
          <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
            03 · Изучено уверенно
          </div>
          <div className="mt-2 font-mono text-3xl font-semibold text-[#99FFE4] tabular-nums">
            {masteredCount}
          </div>
          <div className="mt-1 text-xs text-[#7E7E7E] tabular-nums">
            {masteredPct}% от текущей базы
          </div>
        </div>

        <div className="flex flex-col justify-between p-5">
          <div>
            <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
              04 · Экзамены
            </div>
            <div className="mt-2 font-mono text-3xl font-semibold text-[#FFFFFF] tabular-nums">
              {mockHistory.length}
            </div>
          </div>
          <button
            type="button"
            onClick={onStartMock}
            className="mt-1 w-fit text-xs font-medium text-[#FFC799] underline decoration-[#FFC799]/40 underline-offset-4 hover:text-[#FFCFA8]"
          >
            Начать симуляцию →
          </button>
        </div>
      </div>

      {/* Registry Header & Filter */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#242424] bg-[#141414] px-5 py-3.5">
        <div>
          <h1 className="text-base font-semibold tracking-tight text-[#FFFFFF]">
            Реестр тем AppSec-собеседования
          </h1>
          <p className="mt-0.5 text-xs text-[#7E7E7E]">
            {CATEGORIES.length} классов уязвимостей ·{' '}
            <span className="text-[#FFC799]">P0 SHORT TRACK</span> (Go/Python + PHP/JS),{' '}
            <span className="text-[#EBEBEB]">P1</span> (вторая очередь),{' '}
            <span className="text-[#7E7E7E]">P2</span> (дополнительно)
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div
            role="group"
            aria-label="Фильтр тем по приоритету"
            className="flex border border-[#242424] bg-[#101010] text-xs"
          >
            {(
              [
                ['all', `Все ${CATEGORIES.length}`],
                ['p0-track', 'Short Track · P0'],
                ['p1-track', 'P1'],
                ['p2-track', 'P2'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                aria-pressed={filter === key}
                onClick={() => setFilter(key)}
                className={`px-3 py-1.5 transition ${
                  filter === key
                    ? 'bg-[#242424] font-medium text-[#FFC799]'
                    : 'text-[#7E7E7E] hover:text-[#FFFFFF]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <button
            type="button"
            aria-label="Копировать отфильтрованный перечень тем в буфер обмена"
            onClick={async () => {
              const text = formatRegistryForCopy(rows)
              await navigator.clipboard.writeText(text)
              setCopied(true)
              window.setTimeout(() => setCopied(false), 1800)
            }}
            disabled={rows.length === 0}
            className="inline-flex items-center gap-1.5 border border-[#343434] bg-[#161616] px-3 py-1.5 text-xs font-medium text-[#EBEBEB] transition hover:border-[#FFC799] hover:text-[#FFFFFF] disabled:opacity-40"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-[#99FFE4]" />
                <span role="status" className="text-[#99FFE4]">
                  Скопировано
                </span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5 text-[#A0A0A0]" />
                <span>Копировать список</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => onStartPractice('all')}
            className="bg-[#FFC799] px-3.5 py-1.5 text-xs font-semibold text-[#101010] hover:bg-[#FFCFA8]"
          >
            Тренировать все →
          </button>
        </div>
      </div>

      {/* Swiss Grid Table Header */}
      <div className="hidden border-b border-[#242424] bg-[#101010] font-mono text-[11px] uppercase tracking-wider text-[#505050] md:grid md:grid-cols-12 md:divide-x md:divide-[#242424]">
        <div className="px-4 py-2.5 md:col-span-1">№</div>
        <div className="px-4 py-2.5 md:col-span-4">Класс уязвимости</div>
        <div className="px-4 py-2.5 md:col-span-3">Характерные API и паттерны</div>
        <div className="px-4 py-2.5 md:col-span-2">Покрытие</div>
        <div className="px-4 py-2.5 md:col-span-2">Кейсы</div>
      </div>

      {/* Registry Rows */}
      <div className="divide-y divide-[#242424] select-text">
        {rows.length === 0 ? (
          <div className="p-10 text-center text-xs text-[#505050]">
            Нет тем по выбранному фильтру.
          </div>
        ) : (
          rows.map(({ num, cat, catSnippets, catMastered, langsPresent }) => {
            const hasSnippets = catSnippets.length > 0
            return (
              <div
                key={cat.id}
                className="grid grid-cols-1 transition hover:bg-[#141414] md:grid-cols-12 md:divide-x md:divide-[#242424]"
              >
                <div className="flex items-start justify-between px-4 py-3.5 font-mono text-xs md:col-span-1 md:flex-col md:justify-start md:gap-1.5">
                  <span className="text-[#505050] tabular-nums">{num}</span>
                  <span
                    className={`border px-1.5 py-0.5 text-[10px] font-semibold ${
                      cat.priorityTier === 'P0'
                        ? 'border-[#FFC799]/40 bg-[#FFC799]/10 text-[#FFC799]'
                        : cat.priorityTier === 'P1'
                          ? 'border-[#343434] bg-[#161616] text-[#EBEBEB]'
                          : 'border-[#242424] bg-[#101010] text-[#505050]'
                    }`}
                  >
                    {cat.priorityTier}
                  </span>
                </div>

                <div className="px-4 py-3.5 md:col-span-4">
                  <div className="text-sm font-medium text-[#FFFFFF]">
                    {cat.shortName}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-[#7E7E7E]">
                    {cat.description}
                  </p>
                </div>

                <div className="px-4 py-3.5 font-mono text-[11px] leading-relaxed text-[#A0A0A0] md:col-span-3">
                  {cat.typicalApis.join(' · ')}
                </div>

                <div className="flex items-center justify-between px-4 py-3.5 font-mono text-xs md:col-span-2 md:flex-col md:items-start md:justify-start md:gap-2">
                  <span
                    className={`tabular-nums ${
                      hasSnippets
                        ? catMastered === catSnippets.length
                          ? 'text-[#99FFE4]'
                          : 'text-[#FFFFFF]'
                        : 'text-[#505050]'
                    }`}
                  >
                    {catMastered} / {catSnippets.length}
                  </span>
                  {langsPresent.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {langsPresent.map((l) => (
                        <span
                          key={l}
                          className={`border px-1.5 py-0.5 text-[10px] ${LANGUAGES[l].badgeClass}`}
                        >
                          {LANGUAGES[l].shortLabel}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="flex items-center px-4 py-3.5 md:col-span-2">
                  {hasSnippets ? (
                    <button
                      type="button"
                      onClick={() => onStartPractice(cat.id)}
                      className="whitespace-nowrap text-xs font-medium text-[#FFC799] underline decoration-[#FFC799]/40 underline-offset-4 hover:text-[#FFCFA8]"
                    >
                      Открыть →
                    </button>
                  ) : (
                    <span className="font-mono text-xs text-[#343434]">—</span>
                  )}
                </div>
              </div>
            )
          })
        )}
      </div>
    </div>
  )
}
