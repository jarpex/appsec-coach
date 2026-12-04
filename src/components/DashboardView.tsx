import { Check, Copy } from 'lucide-react'
import { useMemo, useState } from 'react'
import { CATEGORIES, LANGUAGES, type CategoryMeta } from '../data/categories'
import { localizeCategory, useT } from '../i18n'
import { isDueForReview } from '../lib/srs'
import { useAppStore } from '../store/useAppStore'
import type { CategoryId, LanguageId, Snippet } from '../types/domain'
import type { Dict } from '../i18n/ru'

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

function formatRegistryForCopy(rows: RegistryRow[], t: Dict): string {
  const header = `${t.dashboard.registryHeader} (${rows.length}):`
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
        : t.dashboard.noSnippets

    const pct =
      catSnippets.length > 0
        ? ` (${Math.round((catMastered / catSnippets.length) * 100)}%)`
        : ''

    return [
      `${num}. [${cat.priorityTier}] ${cat.name} (${cat.shortName})`,
      `   ${t.dashboard.description}: ${cat.description}`,
      `   ${t.dashboard.patterns}: ${cat.typicalApis.join(', ')}`,
      `   ${t.dashboard.languages}: ${langsSummary}`,
      `   ${t.dashboard.coverage}: ${catMastered} / ${catSnippets.length}${pct}`,
    ].join('\n')
  })

  return `${header}\n\n${lines.join('\n\n')}`
}

export function DashboardView({
  snippets,
  onStartPractice,
  onStartMock,
}: DashboardViewProps) {
  const { t, locale } = useT()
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
        cat: localizeCategory(cat, locale),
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
  }, [snippets, progress, filter, locale])

  return (
    <div>
      {/* 4-column Architectural KPI Strip */}
      <div className="grid grid-cols-2 border-b border-line divide-x divide-y divide-line lg:grid-cols-4 lg:divide-y-0">
        <div className="p-5">
          <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
            01 · {t.dashboard.kpi1}
          </div>
          <div className="mt-2 font-mono text-3xl font-semibold text-fg tabular-nums">
            {totalSnippets}
          </div>
          <div className="mt-1 text-xs text-dim tabular-nums">
            {t.dashboard.kpi1sub} {coveredCategories} {t.dashboard.kpi1tail} {CATEGORIES.length}
          </div>
        </div>

        <div className="p-5">
          <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
            02 · {t.dashboard.kpi2}
          </div>
          <div className="mt-2 font-mono text-3xl font-semibold text-accent tabular-nums">
            {dueCount}
          </div>
          <div className="mt-1 text-xs text-dim">
            {t.dashboard.kpi2sub}
          </div>
        </div>

        <div className="p-5">
          <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
            03 · {t.dashboard.kpi3}
          </div>
          <div className="mt-2 font-mono text-3xl font-semibold text-mint tabular-nums">
            {masteredCount}
          </div>
          <div className="mt-1 text-xs text-dim tabular-nums">
            {masteredPct}% {t.dashboard.kpi3sub}
          </div>
        </div>

        <div className="flex flex-col justify-between p-5">
          <div>
            <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
              04 · {t.dashboard.kpi4}
            </div>
            <div className="mt-2 font-mono text-3xl font-semibold text-fg tabular-nums">
              {mockHistory.length}
            </div>
          </div>
          <button
            type="button"
            onClick={onStartMock}
            className="mt-1 w-fit text-xs font-medium text-accent underline decoration-accent/40 underline-offset-4 hover:text-accent-hover"
          >
            {t.dashboard.startSimulation}
          </button>
        </div>
      </div>

      {/* Registry Header & Filter */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line bg-surface-2 px-5 py-3.5">
        <div>
          <h1 className="text-canvas font-semibold tracking-tight text-fg">
            {t.dashboard.registryTitle}
          </h1>
          <p className="mt-0.5 text-xs text-dim">
            {CATEGORIES.length} {t.dashboard.classesCount}{' '}
            <span className="text-accent">P0 SHORT TRACK</span> (Go/Python + PHP/JS),{' '}
            <span className="text-fg-soft">P1</span> ({t.dashboard.p1note}),{' '}
            <span className="text-dim">P2</span> ({t.dashboard.p2note})
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div
            role="group"
            aria-label={t.dashboard.colClass}
            className="flex border border-line bg-canvas text-xs"
          >
            {(
              [
                ['all', `${t.dashboard.allCount} ${CATEGORIES.length}`],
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
                    ? 'bg-line font-medium text-accent'
                    : 'text-dim hover:text-fg'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <button
            type="button"
            aria-label={t.dashboard.copyList}
            onClick={async () => {
              const text = formatRegistryForCopy(rows, t)
              await navigator.clipboard.writeText(text)
              setCopied(true)
              window.setTimeout(() => setCopied(false), 1800)
            }}
            disabled={rows.length === 0}
            className="inline-flex items-center gap-1.5 border border-line-strong bg-surface px-3 py-1.5 text-xs font-medium text-fg-soft transition hover:border-accent hover:text-fg disabled:opacity-40"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-mint" />
                <span role="status" className="text-mint">
                  {t.dashboard.copiedToast}
                </span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5 text-muted" />
                <span>{t.dashboard.copyList}</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => onStartPractice('all')}
            className="bg-accent px-3.5 py-1.5 text-xs font-semibold text-canvas hover:bg-accent-hover"
          >
            {t.dashboard.trainAll}
          </button>
        </div>
      </div>

      {/* Swiss Grid Table Header */}
      <div className="hidden border-b border-line bg-canvas font-mono text-[11px] uppercase tracking-wider text-faint md:grid md:grid-cols-12 md:divide-x md:divide-line">
        <div className="px-4 py-2.5 md:col-span-1">№</div>
        <div className="px-4 py-2.5 md:col-span-4">{t.dashboard.colClass}</div>
        <div className="px-4 py-2.5 md:col-span-3">{t.dashboard.colApis}</div>
        <div className="px-4 py-2.5 md:col-span-2">{t.dashboard.colCoverage}</div>
        <div className="px-4 py-2.5 md:col-span-2">{t.dashboard.colCases}</div>
      </div>

      {/* Registry Rows */}
      <div className="divide-y divide-line select-text">
        {rows.length === 0 ? (
          <div className="p-10 text-center text-xs text-faint">
            {t.dashboard.noTopics}
          </div>
        ) : (
          rows.map(({ num, cat, catSnippets, catMastered, langsPresent }) => {
            const hasSnippets = catSnippets.length > 0
            return (
              <div
                key={cat.id}
                className="grid grid-cols-1 transition hover:bg-surface-2 md:grid-cols-12 md:divide-x md:divide-line"
              >
                <div className="flex items-start justify-between px-4 py-3.5 font-mono text-xs md:col-span-1 md:flex-col md:justify-start md:gap-1.5">
                  <span className="text-faint tabular-nums">{num}</span>
                  <span
                    className={`border px-1.5 py-0.5 text-[10px] font-semibold ${
                      cat.priorityTier === 'P0'
                        ? 'border-accent/40 bg-accent/10 text-accent'
                        : cat.priorityTier === 'P1'
                          ? 'border-line-strong bg-surface text-fg-soft'
                          : 'border-line bg-canvas text-faint'
                    }`}
                  >
                    {cat.priorityTier}
                  </span>
                </div>

                <div className="px-4 py-3.5 md:col-span-4">
                  <div className="text-sm font-medium text-fg">
                    {cat.shortName}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-dim">
                    {cat.description}
                  </p>
                </div>

                <div className="px-4 py-3.5 font-mono text-[11px] leading-relaxed text-muted md:col-span-3">
                  {cat.typicalApis.join(' · ')}
                </div>

                <div className="flex items-center justify-between px-4 py-3.5 font-mono text-xs md:col-span-2 md:flex-col md:items-start md:justify-start md:gap-2">
                  <span
                    className={`tabular-nums ${
                      hasSnippets
                        ? catMastered === catSnippets.length
                          ? 'text-mint'
                          : 'text-fg'
                        : 'text-faint'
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
                      className="whitespace-nowrap text-xs font-medium text-accent underline decoration-accent/40 underline-offset-4 hover:text-accent-hover"
                    >
                      {t.dashboard.open}
                    </button>
                  ) : (
                    <span className="font-mono text-xs text-line-strong">—</span>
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
