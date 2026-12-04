import { ChevronLeft, ChevronRight, List, RotateCcw, Shuffle, X } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { CATEGORIES, CATEGORY_MAP, LANGUAGES, type PriorityTier } from '../data/categories'
import { localizeCategory, useT } from '../i18n'
import { shuffleFisherYates } from '../lib/exam'
import { computeLineMatchScore, isDueForReview } from '../lib/srs'
import { useAppStore } from '../store/useAppStore'
import type {
  CategoryId,
  Difficulty,
  LanguageId,
  SelfRating,
  Snippet,
} from '../types/domain'
import { CategoryPicker } from './CategoryPicker'
import { CodeViewer } from './CodeViewer'

interface PracticeWorkspaceProps {
  snippets: Snippet[]
  initialSnippetId?: string | null
  initialCategoryFilter?: CategoryId | 'all'
  navigationNonce?: number
}

type TrackFilter = 'all' | 'short-track' | PriorityTier
type StatusFilter = 'all' | 'new' | 'due' | 'weak'

const SHORT_TRACK_LANGS = new Set<LanguageId>(['go', 'python', 'php', 'javascript'])

export function PracticeWorkspace({
  snippets,
  initialSnippetId,
  initialCategoryFilter = 'all',
  navigationNonce = 0,
}: PracticeWorkspaceProps) {
  const { t, locale } = useT()
  const progress = useAppStore((s) => s.progress)
  const settings = useAppStore((s) => s.settings)
  const recordAttempt = useAppStore((s) => s.recordAttempt)
  const saveNote = useAppStore((s) => s.saveNote)

  const [trackFilter, setTrackFilter] = useState<TrackFilter>('all')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [difficultyFilter, setDifficultyFilter] = useState<Difficulty | 'all'>('all')
  const [languageFilter, setLanguageFilter] = useState<LanguageId | 'all'>('all')
  const [categoryFilter, setCategoryFilter] = useState<CategoryId | 'all'>(
    initialCategoryFilter,
  )
  const [shuffledIds, setShuffledIds] = useState<string[] | null>(null)
  const [catalogOpen, setCatalogOpen] = useState(false)
  const [catalogSearch, setCatalogSearch] = useState('')

  // Sync filters when the parent requests a new category or bumps the nav nonce.
  // Render-time guarded adjustment (React "adjusting state when a prop changes").
  const [prevNavKey, setPrevNavKey] = useState(
    () => `${initialCategoryFilter}\u0000${navigationNonce}`,
  )
  const navKey = `${initialCategoryFilter}\u0000${navigationNonce}`
  if (navKey !== prevNavKey) {
    setPrevNavKey(navKey)
    setCategoryFilter(initialCategoryFilter)
    if (navigationNonce > 0) {
      setTrackFilter('all')
      setStatusFilter('all')
      setDifficultyFilter('all')
      setLanguageFilter('all')
      setShuffledIds(null)
    }
  }

  const localizedCategories = useMemo(
    () => CATEGORIES.map((cat) => localizeCategory(cat, locale)),
    [locale],
  )
  const localizedCategoryMap = useMemo(
    () =>
      Object.fromEntries(localizedCategories.map((c) => [c.id, c])) as Record<
        string,
        (typeof localizedCategories)[number]
      >,
    [localizedCategories],
  )

  const filteredSnippets = useMemo(() => {
    const base = snippets.filter((s) => {
      if (languageFilter !== 'all' && s.language !== languageFilter) return false
      if (categoryFilter !== 'all' && s.category !== categoryFilter) return false
      if (difficultyFilter !== 'all' && s.difficulty !== difficultyFilter) return false

      const tier = CATEGORY_MAP[s.category]?.priorityTier
      if (trackFilter === 'short-track') {
        if (!SHORT_TRACK_LANGS.has(s.language) || tier !== 'P0') return false
      } else if (trackFilter !== 'all' && tier !== trackFilter) {
        return false
      }

      const p = progress[s.id]
      if (statusFilter === 'new') {
        if (p && p.attempts > 0) return false
      } else if (statusFilter === 'due') {
        if (!p || p.attempts === 0 || !isDueForReview(p)) return false
      } else if (statusFilter === 'weak') {
        if (!p || (p.lastRating !== 'missed' && p.lastRating !== 'with_hints')) {
          return false
        }
      }

      return true
    })

    if (!shuffledIds) return base
    const order = new Map(shuffledIds.map((id, i) => [id, i]))
    return [...base].sort(
      (a, b) => (order.get(a.id) ?? Number.MAX_SAFE_INTEGER) - (order.get(b.id) ?? Number.MAX_SAFE_INTEGER),
    )
  }, [
    snippets,
    languageFilter,
    categoryFilter,
    difficultyFilter,
    trackFilter,
    statusFilter,
    progress,
    shuffledIds,
  ])

  const [activeId, setActiveId] = useState<string | null>(
    initialSnippetId ?? filteredSnippets[0]?.id ?? null,
  )

  // Keep activeId in sync with an externally requested snippet (render-time guard).
  const [prevInitialSnippetId, setPrevInitialSnippetId] =
    useState(initialSnippetId)
  if (initialSnippetId !== prevInitialSnippetId) {
    setPrevInitialSnippetId(initialSnippetId)
    if (initialSnippetId) {
      setActiveId(initialSnippetId)
    }
  }

  // Fall back to the first filtered snippet when the active one is filtered out.
  if (
    filteredSnippets.length > 0 &&
    (!activeId || !filteredSnippets.some((s) => s.id === activeId))
  ) {
    setActiveId(filteredSnippets[0].id)
  }

  const activeIndex =
    filteredSnippets.length === 0
      ? -1
      : Math.max(
          0,
          filteredSnippets.findIndex((s) => s.id === activeId),
        )
  const activeSnippet = activeIndex >= 0 ? filteredSnippets[activeIndex] : null

  const [selectedLines, setSelectedLines] = useState<number[]>([])
  const [selectedCategory, setSelectedCategory] = useState<CategoryId | 'safe' | ''>('')
  const [hintsShown, setHintsShown] = useState(0)
  const [revealed, setRevealed] = useState(false)
  const [notesDraft, setNotesDraft] = useState('')
  const [noteSavedFlag, setNoteSavedFlag] = useState(false)
  const [ratedThisRound, setRatedThisRound] = useState<SelfRating | null>(null)

  // Reset per-snippet answer state during render when the active snippet changes.
  // Guarded adjustment (React "adjusting state when a prop changes" pattern) avoids
  // an effect-driven cascading re-render.
  const [prevSnippetId, setPrevSnippetId] = useState<string | null>(null)
  if (activeSnippet && activeSnippet.id !== prevSnippetId) {
    setPrevSnippetId(activeSnippet.id)
    setSelectedLines([])
    setSelectedCategory('')
    setHintsShown(0)
    setRevealed(false)
    setRatedThisRound(null)
    setNoteSavedFlag(false)
    setNotesDraft(progress[activeSnippet.id]?.notes ?? '')
  }

  const hasActiveFilter =
    trackFilter !== 'all' ||
    statusFilter !== 'all' ||
    difficultyFilter !== 'all' ||
    languageFilter !== 'all' ||
    categoryFilter !== 'all' ||
    shuffledIds !== null

  const resetAllFilters = () => {
    setTrackFilter('all')
    setStatusFilter('all')
    setDifficultyFilter('all')
    setLanguageFilter('all')
    setCategoryFilter('all')
    setShuffledIds(null)
  }

  const handleShuffle = () => {
    const ids = shuffleFisherYates(snippets.map((s) => s.id))
    setShuffledIds(ids)
    const idOrder = new Map(ids.map((id, i) => [id, i]))
    const first = [...filteredSnippets].sort(
      (a, b) => (idOrder.get(a.id) ?? 0) - (idOrder.get(b.id) ?? 0),
    )[0]
    if (first) setActiveId(first.id)
  }

  const handleResetAttempt = () => {
    setSelectedLines([])
    setSelectedCategory('')
    setHintsShown(0)
    setRevealed(false)
    setRatedThisRound(null)
  }

  const handleNext = useCallback(() => {
    if (filteredSnippets.length === 0) return
    const nextIdx = (activeIndex + 1) % filteredSnippets.length
    setActiveId(filteredSnippets[nextIdx].id)
  }, [filteredSnippets, activeIndex])

  const handlePrev = useCallback(() => {
    if (filteredSnippets.length === 0) return
    const prevIdx =
      (activeIndex - 1 + filteredSnippets.length) % filteredSnippets.length
    setActiveId(filteredSnippets[prevIdx].id)
  }, [filteredSnippets, activeIndex])

  const handleRate = useCallback(
    (rating: SelfRating) => {
      if (!activeSnippet || ratedThisRound !== null) return
      recordAttempt(activeSnippet.id, rating, notesDraft)
      setRatedThisRound(rating)
    },
    [activeSnippet, ratedThisRound, recordAttempt, notesDraft],
  )

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return
      const target =
        e.target instanceof HTMLElement ? e.target : null
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT')
      ) {
        return
      }
      if (e.key === '[') {
        e.preventDefault()
        handlePrev()
      } else if (e.key === ']') {
        e.preventDefault()
        handleNext()
      } else if (e.key.toLowerCase() === 'h' && activeSnippet && !revealed) {
        setHintsShown((h) => Math.min(h + 1, activeSnippet.hints.length))
      } else if (
        e.key === 'Enter' &&
        activeSnippet &&
        !revealed &&
        target?.tagName !== 'BUTTON' &&
        target?.getAttribute('role') !== 'option'
      ) {
        e.preventDefault()
        setRevealed(true)
      } else if (revealed && activeSnippet && ratedThisRound === null) {
        if (e.key === '1') handleRate('missed')
        if (e.key === '2') handleRate('with_hints')
        if (e.key === '3') handleRate('confident')
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [activeSnippet, revealed, handlePrev, handleNext, handleRate, ratedThisRound])

  const catalogItems = useMemo(() => {
    const q = catalogSearch.trim().toLowerCase()
    const indexed = filteredSnippets.map((s, idx) => ({ s, idx }))
    if (!q) return indexed
    return indexed.filter(({ s }) => {
      if (settings.hideCategoryInPractice && s.id !== activeSnippet?.id) {
        return (
          LANGUAGES[s.language].label.toLowerCase().includes(q) ||
          s.difficulty.toLowerCase().includes(q)
        )
      }
      return (
        s.title.toLowerCase().includes(q) ||
        s.id.toLowerCase().includes(q) ||
        s.tags.some((t) => t.toLowerCase().includes(q)) ||
        LANGUAGES[s.language].label.toLowerCase().includes(q)
      )
    })
  }, [filteredSnippets, catalogSearch, settings.hideCategoryInPractice, activeSnippet?.id])

  if (snippets.length === 0) {
    return (
      <div className="p-12 text-center text-sm text-dim">
        {t.practice.emptyBase}
      </div>
    )
  }

  const lineScore = activeSnippet
    ? computeLineMatchScore(
        selectedLines,
        activeSnippet.vulnerableLines,
        activeSnippet.isVulnerable,
      )
    : 0

  const categoryCorrect = activeSnippet
    ? activeSnippet.isVulnerable
      ? selectedCategory === activeSnippet.category
      : selectedCategory === 'safe'
    : false

  const isBlindHidden = settings.hideCategoryInPractice && !revealed

  return (
    <div>
      {/* Filter Toolbar */}
      <div
        role="region"
        aria-label={t.practice.suspiciousLines}
        className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-canvas px-5 py-2.5"
      >
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Priority Track */}
          <div
            role="group"
            aria-label={t.practice.topicAll}
            className="flex border border-line bg-surface-2 text-xs"
          >
            {(
              [
                ['all', t.common.all],
                ['short-track', 'Short Track'],
                ['P0', 'P0'],
                ['P1', 'P1'],
                ['P2', 'P2'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                aria-pressed={trackFilter === key}
                onClick={() => setTrackFilter(key)}
                className={`px-2.5 py-1 transition ${
                  trackFilter === key
                    ? 'bg-accent font-semibold text-canvas'
                    : 'text-muted hover:text-fg'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <select
            aria-label={t.practice.statusAll}
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as StatusFilter)}
            className="border border-line bg-input px-2.5 py-1 text-xs text-fg-soft outline-none focus:border-accent"
          >
            <option value="all">{t.practice.statusAll}</option>
            <option value="new">{t.practice.statusNew}</option>
            <option value="due">{t.practice.statusDue}</option>
            <option value="weak">{t.practice.statusWeak}</option>
          </select>

          <select
            aria-label={t.practice.levelAll}
            value={difficultyFilter}
            onChange={(e) => setDifficultyFilter(e.target.value as Difficulty | 'all')}
            className="border border-line bg-input px-2.5 py-1 text-xs text-fg-soft outline-none focus:border-accent"
          >
            <option value="all">{t.practice.levelAll}</option>
            <option value="junior">Junior</option>
            <option value="middle">Middle</option>
            <option value="senior">Senior</option>
          </select>

          <select
            aria-label={t.practice.langAll}
            value={languageFilter}
            onChange={(e) => setLanguageFilter(e.target.value as LanguageId | 'all')}
            className="border border-line bg-input px-2.5 py-1 text-xs text-fg-soft outline-none focus:border-accent"
          >
            <option value="all">{t.practice.langAll}</option>
            {Object.values(LANGUAGES).map((lang) => (
              <option key={lang.id} value={lang.id}>
                {lang.label}
              </option>
            ))}
          </select>

          <select
            aria-label={t.practice.topicAll}
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value as CategoryId | 'all')}
            className="max-w-[185px] border border-line bg-input px-2.5 py-1 text-xs text-fg-soft outline-none focus:border-accent"
          >
            <option value="all">{t.practice.topicAll} ({CATEGORIES.length})</option>
            {localizedCategories.map((cat) => (
              <option key={cat.id} value={cat.id}>
                [{cat.priorityTier}] {cat.shortName}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={resetAllFilters}
            disabled={!hasActiveFilter}
            aria-label={t.common.reset}
            className="border border-line-strong bg-surface px-2.5 py-1 text-xs text-muted transition hover:border-accent hover:text-fg disabled:border-line disabled:text-faint disabled:opacity-40"
          >
            {t.common.reset}
          </button>
        </div>

        {/* Navigation & Catalog Controls */}
        <div className="flex shrink-0 items-center gap-2 font-mono text-xs text-dim tabular-nums">
          <span className="min-w-[68px] text-right">
            {filteredSnippets.length > 0
              ? `${String(activeIndex + 1).padStart(2, '0')} / ${String(
                  filteredSnippets.length,
                ).padStart(2, '0')}`
              : '00 / 00'}
          </span>

          <button
            type="button"
            onClick={handleShuffle}
            disabled={filteredSnippets.length < 2}
            aria-pressed={shuffledIds !== null}
            aria-label={t.practice.shuffle}
            title={t.practice.shuffle}
            className={`inline-flex items-center gap-1 border px-2 py-1 text-[11px] transition disabled:opacity-30 ${
              shuffledIds !== null
                ? 'border-accent/50 bg-accent/10 text-accent'
                : 'border-line bg-surface text-muted hover:text-fg'
            }`}
          >
            <Shuffle className="h-3 w-3" />
            <span className="hidden xl:inline">{t.practice.shuffle}</span>
          </button>

          <button
            type="button"
            onClick={() => setCatalogOpen((o) => !o)}
            disabled={filteredSnippets.length === 0}
            aria-expanded={catalogOpen}
            aria-controls="practice-catalog-panel"
            className={`inline-flex min-w-[104px] items-center justify-center gap-1.5 border px-2.5 py-1 text-[11px] transition disabled:opacity-30 ${
              catalogOpen
                ? 'border-accent bg-input text-accent'
                : 'border-line bg-surface text-fg-soft hover:border-line-strong'
            }`}
          >
            <List className="h-3.5 w-3.5" />
            <span>{t.practice.list} ({filteredSnippets.length})</span>
          </button>

          <div className="flex border border-line">
            <button
              type="button"
              onClick={handlePrev}
              disabled={filteredSnippets.length === 0}
              aria-label={t.practice.redo}
              className="border-r border-line bg-surface p-1.5 text-muted hover:text-fg disabled:opacity-30"
              title="[ ("
            >
              <ChevronLeft className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={handleNext}
              disabled={filteredSnippets.length === 0}
              aria-label={t.practice.nextCase}
              className="bg-surface p-1.5 text-muted hover:text-fg disabled:opacity-30"
              title="] )"
            >
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Collapsible Searchable Catalog Drawer */}
      {catalogOpen && filteredSnippets.length > 0 && (
        <div
          id="practice-catalog-panel"
          className="border-b border-line bg-surface-2 p-4 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <input
              type="search"
              value={catalogSearch}
              onChange={(e) => setCatalogSearch(e.target.value)}
              aria-label={t.practice.searchNormal}
              placeholder={
                settings.hideCategoryInPractice
                  ? t.practice.searchBlind
                  : t.practice.searchNormal
              }
              className="w-full max-w-md border border-line bg-input px-3 py-1.5 text-xs text-fg placeholder:text-faint outline-none focus:border-accent"
            />
            <button
              type="button"
              onClick={() => setCatalogOpen(false)}
              className="text-xs text-dim hover:text-fg"
            >
              {t.practice.closeList}
            </button>
          </div>

          <div
            role="listbox"
            aria-label={t.practice.list}
            className="max-h-64 overflow-y-auto border border-line bg-canvas divide-y divide-line-faint"
          >
            {catalogItems.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-faint">
                {t.practice.noMatches}
              </div>
            ) : (
              catalogItems.map(({ s, idx }) => {
                const isActive = s.id === activeSnippet?.id
                const p = progress[s.id]
                const statusDot =
                  p?.lastRating === 'confident'
                    ? 'bg-mint'
                    : p?.lastRating === 'missed'
                      ? 'bg-coral'
                      : p?.lastRating === 'with_hints'
                        ? 'bg-accent'
                        : 'bg-line-strong'
                const hideItemMeta = settings.hideCategoryInPractice && !(isActive && revealed)

                return (
                  <button
                    key={s.id}
                    type="button"
                    role="option"
                    aria-selected={isActive}
                    onClick={() => {
                      setActiveId(s.id)
                      setCatalogOpen(false)
                    }}
                    className={`flex w-full items-center justify-between gap-3 px-3.5 py-2 text-left text-xs transition ${
                      isActive
                        ? 'border-l-2 border-l-accent bg-input text-fg'
                        : 'border-l-2 border-l-transparent text-muted hover:bg-surface hover:text-fg'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2.5">
                      <span className={`h-1.5 w-1.5 shrink-0 ${statusDot}`} />
                      <span className="font-mono text-[11px] text-faint tabular-nums">
                        {String(idx + 1).padStart(2, '0')}
                      </span>
                      <span
                        className={`shrink-0 border px-1.5 py-0.5 font-mono text-[10px] ${
                          LANGUAGES[s.language].badgeClass
                        }`}
                      >
                        {LANGUAGES[s.language].shortLabel}
                      </span>
                      <span className="truncate font-medium">
                        {hideItemMeta
                          ? `${t.practice.caseWord} #${String(idx + 1).padStart(2, '0')} (${t.practice.caseHidden})`
                          : s.title}
                      </span>
                    </span>
                    <span className="shrink-0 font-mono text-[10px] uppercase text-dim">
                      {s.difficulty}
                    </span>
                  </button>
                )
              })
            )}
          </div>
        </div>
      )}

      {!activeSnippet ? (
        <div className="p-16 text-center text-sm text-dim">
          {t.practice.noCases}{' '}
          <button
            type="button"
            onClick={resetAllFilters}
            className="text-accent underline underline-offset-4"
          >
            {t.practice.resetFilters}
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 lg:divide-x lg:divide-line">
          {/* Left: Code */}
          <div className="p-5 space-y-4 lg:col-span-7">
            <div className="flex flex-wrap items-baseline justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                <span
                  className={`border px-2 py-0.5 font-semibold tracking-wider ${
                    LANGUAGES[activeSnippet.language].badgeClass
                  }`}
                >
                  {LANGUAGES[activeSnippet.language].shortLabel}
                </span>
                <span className="border border-line bg-surface-2 px-2 py-0.5 uppercase text-muted">
                  {activeSnippet.difficulty}
                </span>
                {!isBlindHidden && (
                  <span className="border border-line-strong bg-input px-2 py-0.5 text-accent">
                    {activeSnippet.isVulnerable
                      ? localizedCategoryMap[activeSnippet.category]?.shortName
                      : t.common.safeCode.toUpperCase()}
                  </span>
                )}
              </div>
              {!isBlindHidden && (
                <span className="font-mono text-[11px] text-faint">
                  {activeSnippet.id}
                </span>
              )}
            </div>

            <h1 className="text-xl font-semibold tracking-tight text-fg">
              {isBlindHidden
                ? `${t.practice.caseWord} #${String(activeIndex + 1).padStart(2, '0')} · ${t.practice.caseTitle}`
                : activeSnippet.title}
            </h1>

            <CodeViewer
              code={activeSnippet.code}
              language={LANGUAGES[activeSnippet.language].shikiLang}
              languageLabel={LANGUAGES[activeSnippet.language].shortLabel}
              interactive
              selectedLines={selectedLines}
              onChangeSelectedLines={setSelectedLines}
              revealedVulnerableLines={activeSnippet.vulnerableLines}
              showReveal={revealed}
            />
          </div>

          {/* Right: Structured Review */}
          <div className="divide-y divide-line lg:col-span-5">
            {/* Step 01: Lines */}
            <div className="p-5 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-wider text-dim">
                  01 · {t.practice.suspiciousLines}
                </span>
                <span className="font-mono text-[11px] text-faint tabular-nums">
                  {selectedLines.length} {t.practice.marks}
                </span>
              </div>

              {selectedLines.length === 0 ? (
                <div className="text-xs text-faint">
                  {t.practice.markHint}
                </div>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {selectedLines.map((line) => (
                    <button
                      key={line}
                      type="button"
                      disabled={revealed}
                      aria-label={`${t.codeViewer.clearEsc} ${line}`}
                      onClick={() =>
                        setSelectedLines(selectedLines.filter((l) => l !== line))
                      }
                      className="inline-flex items-center gap-1 border border-accent/40 bg-accent/10 px-2 py-0.5 font-mono text-xs text-accent hover:bg-accent/20 disabled:opacity-60 tabular-nums"
                    >
                      <span>L{line}</span>
                      {!revealed && <X className="h-3 w-3" />}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Step 02: Category */}
            <div className="p-5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-wider text-dim">
                  02 · {t.practice.vulnClassLabel}
                </span>
                {selectedCategory && (
                  <span className="text-xs font-medium text-accent">
                    {selectedCategory === 'safe'
                      ? t.common.safeCode
                      : localizedCategoryMap[selectedCategory]?.shortName}
                  </span>
                )}
              </div>

              <CategoryPicker
                value={selectedCategory}
                onChange={(val) => {
                  setSelectedCategory(val)
                  if (val === 'safe') {
                    setSelectedLines([])
                  }
                }}
                disabled={revealed}
              />
            </div>

            {/* Step 03: Hypothesis, Hints, Submit */}
            <div className="p-5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-wider text-dim">
                  03 · {t.practice.hypothesis}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    saveNote(activeSnippet.id, notesDraft)
                    setNoteSavedFlag(true)
                    window.setTimeout(() => setNoteSavedFlag(false), 1800)
                  }}
                  className="text-[11px] text-muted underline decoration-line-strong underline-offset-4 hover:text-fg"
                >
                  {noteSavedFlag ? t.practice.saved : t.practice.saveNote}
                </button>
              </div>

              <textarea
                rows={3}
                value={notesDraft}
                onChange={(e) => setNotesDraft(e.target.value)}
                aria-label={t.practice.hypothesis}
                placeholder={t.practice.markHint}
                className="w-full border border-line bg-input p-3 text-xs leading-relaxed text-fg placeholder:text-faint outline-none focus:border-accent"
              />

              {activeSnippet.hints.length > 0 && !revealed && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <button
                      type="button"
                      onClick={() =>
                        setHintsShown((h) =>
                          Math.min(h + 1, activeSnippet.hints.length),
                        )
                      }
                      disabled={hintsShown >= activeSnippet.hints.length}
                      className="text-xs text-accent underline decoration-accent/40 underline-offset-4 hover:text-accent-hover disabled:text-faint disabled:no-underline"
                    >
                      {t.practice.hint} ({hintsShown}/{activeSnippet.hints.length}) · [H]
                    </button>
                  </div>

                  {hintsShown > 0 && (
                    <div
                      aria-live="polite"
                      className="border-l-2 border-accent bg-surface px-3 py-2 space-y-1.5 text-xs text-fg-soft"
                    >
                      {activeSnippet.hints.slice(0, hintsShown).map((hint, i) => (
                        <p key={i}>
                          <span className="font-mono text-accent">
                            0{i + 1}.
                          </span>{' '}
                          {hint}
                        </p>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <div className="flex gap-2 pt-1">
                {!revealed ? (
                  <button
                    type="button"
                    onClick={() => setRevealed(true)}
                    className="w-full bg-accent px-4 py-2.5 text-xs font-semibold uppercase tracking-wider text-canvas transition hover:bg-accent-hover"
                  >
                    {t.practice.checkAnswer}
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={handleResetAttempt}
                      className="inline-flex items-center gap-2 border border-line-strong bg-surface px-4 py-2 text-xs font-medium text-fg-soft hover:border-faint"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      {t.practice.redo}
                    </button>
                    {filteredSnippets.length > 1 && (
                      <button
                        type="button"
                        onClick={handleNext}
                        className="ml-auto inline-flex items-center gap-1.5 bg-accent px-4 py-2 text-xs font-semibold text-canvas hover:bg-accent-hover"
                      >
                        {t.practice.nextCase}
                      </button>
                    )}
                  </>
                )}
              </div>
            </div>

            {/* Revealed Explanation */}
            {revealed && (
              <div
                aria-live="polite"
                className="bg-surface-2 divide-y divide-line"
              >
                {/* Verdict */}
                <div className="p-5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span
                      className={`font-mono text-xs font-semibold uppercase tracking-wider ${
                        activeSnippet.isVulnerable
                          ? 'text-coral'
                          : 'text-mint'
                      }`}
                    >
                      {activeSnippet.isVulnerable
                        ? localizedCategoryMap[activeSnippet.category]?.name
                        : t.common.safeCode}
                    </span>
                  </div>

                  <div className="flex flex-wrap gap-3 font-mono text-xs tabular-nums">
                    <span
                      className={
                        lineScore >= 0.8
                          ? 'text-mint'
                          : lineScore > 0
                            ? 'text-accent'
                            : 'text-coral'
                      }
                    >
                      {t.practice.lineScore} {Math.round(lineScore * 100)}%
                    </span>
                    <span
                      className={
                        selectedCategory === ''
                          ? 'text-accent'
                          : categoryCorrect
                            ? 'text-mint'
                            : 'text-coral'
                      }
                    >
                      {t.practice.classLabel}{' '}
                      {selectedCategory === ''
                        ? t.practice.notChosen
                        : categoryCorrect
                          ? t.practice.correct
                          : t.practice.wrong}
                    </span>
                  </div>
                </div>

                {/* Root Cause & Exploitation */}
                <div className="p-5 space-y-4 text-xs leading-relaxed text-fg-soft">
                  <div>
                    <div className="mb-1 font-mono text-[11px] uppercase tracking-wider text-dim">
                      {t.practice.rootCause}
                    </div>
                    <p>{activeSnippet.explanation.rootCause}</p>
                  </div>

                  <div>
                    <div className="mb-1 font-mono text-[11px] uppercase tracking-wider text-dim">
                      {t.mock.exploitation}
                    </div>
                    <p>{activeSnippet.explanation.exploitation}</p>
                  </div>

                  <div>
                    <div className="mb-2 font-mono text-[11px] uppercase tracking-wider text-mint">
                      {t.practice.fix}
                    </div>
                    <CodeViewer
                      code={activeSnippet.explanation.fixCode}
                      language={LANGUAGES[activeSnippet.language].shikiLang}
                    />
                    <p className="mt-2 text-muted">
                      {activeSnippet.explanation.fixNotes}
                    </p>
                  </div>

                  <div>
                    <div className="mb-2 font-mono text-[11px] uppercase tracking-wider text-accent">
                      {t.mock.checklist}
                    </div>
                    <ol className="space-y-1.5">
                      {activeSnippet.explanation.interviewChecklist.map(
                        (item, i) => (
                          <li key={i} className="flex items-start gap-2.5">
                            <span className="font-mono text-[11px] text-faint tabular-nums">
                              {String(i + 1).padStart(2, '0')}
                            </span>
                            <span>{item}</span>
                          </li>
                        ),
                      )}
                    </ol>
                  </div>
                </div>

                {/* SRS Self-Rating */}
                <div className="p-5 space-y-2.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono text-[11px] uppercase tracking-wider text-dim">
                      {t.practice.nextReview}
                    </span>
                    {ratedThisRound && (
                      <span
                        role="status"
                        className="font-mono text-[11px] text-mint"
                      >
                        {t.practice.recorded} ({ratedThisRound})
                      </span>
                    )}
                  </div>

                  <div className="grid grid-cols-3 border border-line divide-x divide-line">
                    <button
                      type="button"
                      disabled={ratedThisRound !== null}
                      onClick={() => handleRate('missed')}
                      className={`px-2 py-2.5 text-xs font-medium transition disabled:cursor-default ${
                        ratedThisRound === 'missed'
                          ? 'bg-coral/20 text-coral'
                          : 'bg-canvas text-coral hover:bg-input disabled:opacity-40'
                      }`}
                    >
                      {t.practice.missed} <span className="font-mono opacity-50">[1]</span>
                    </button>
                    <button
                      type="button"
                      disabled={ratedThisRound !== null}
                      onClick={() => handleRate('with_hints')}
                      className={`px-2 py-2.5 text-xs font-medium transition disabled:cursor-default ${
                        ratedThisRound === 'with_hints'
                          ? 'bg-accent/20 text-accent'
                          : 'bg-canvas text-accent hover:bg-input disabled:opacity-40'
                      }`}
                    >
                      {t.practice.withHints} <span className="font-mono opacity-50">[2]</span>
                    </button>
                    <button
                      type="button"
                      disabled={ratedThisRound !== null}
                      onClick={() => handleRate('confident')}
                      className={`px-2 py-2.5 text-xs font-medium transition disabled:cursor-default ${
                        ratedThisRound === 'confident'
                          ? 'bg-mint/20 text-mint'
                          : 'bg-canvas text-mint hover:bg-input disabled:opacity-40'
                      }`}
                    >
                      {t.practice.confident} <span className="font-mono opacity-50">[3]</span>
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
