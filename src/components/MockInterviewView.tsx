import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { CATEGORIES, LANGUAGES } from '../data/categories'
import { localizeCategory, useT } from '../i18n'
import { buildExamSession, filterExamPool, type ExamPreset } from '../lib/exam'
import { computeLineMatchScore } from '../lib/srs'
import { useAppStore } from '../store/useAppStore'
import type { CategoryId, MockInterviewResult, Snippet } from '../types/domain'
import { CategoryPicker } from './CategoryPicker'
import { CodeViewer } from './CodeViewer'

interface MockInterviewViewProps {
  snippets: Snippet[]
  onRunningChange?: (running: boolean) => void
}

interface AnswerDraft {
  selectedLines: number[]
  selectedCategory: CategoryId | 'safe' | null
  timeSpentSeconds: number
}

const EMPTY_ANSWER: AnswerDraft = {
  selectedLines: [],
  selectedCategory: null,
  timeSpentSeconds: 0,
}

export function MockInterviewView({
  snippets,
  onRunningChange,
}: MockInterviewViewProps) {
  const { t, locale } = useT()
  const addMockResult = useAppStore((s) => s.addMockResult)
  const mockHistory = useAppStore((s) => s.mockHistory)

  const [phase, setPhase] = useState<'setup' | 'running' | 'summary'>('setup')
  const [preset, setPreset] = useState<ExamPreset>('short-track')
  const [minutesInput, setMinutesInput] = useState('15')
  const [questionLimit, setQuestionLimit] = useState(5)
  const [safeRatio, setSafeRatio] = useState<number>(0.2)

  const [sessionSnippets, setSessionSnippets] = useState<Snippet[]>([])
  const [currentIdx, setCurrentIdx] = useState(0)
  const [endAtMs, setEndAtMs] = useState<number | null>(null)
  const [sessionDurationLimitSec, setSessionDurationLimitSec] = useState(15 * 60)
  const [secondsLeft, setSecondsLeft] = useState(0)
  const [itemStartTime, setItemStartTime] = useState(() => Date.now())
  const [confirmEarlyFinish, setConfirmEarlyFinish] = useState(false)

  const [answers, setAnswers] = useState<Record<string, AnswerDraft>>({})

  const [activeResult, setActiveResult] = useState<MockInterviewResult | null>(null)
  const [expandedSummaryId, setExpandedSummaryId] = useState<string | null>(null)

  const snippetsById = useMemo(
    () => new Map(snippets.map((s) => [s.id, s])),
    [snippets],
  )

  const localizedCategoryMap = useMemo(() => {
    const map: Record<string, { shortName: string; name: string }> = {}
    for (const cat of CATEGORIES) {
      const lc = localizeCategory(cat, locale)
      map[cat.id] = { shortName: lc.shortName, name: lc.name }
    }
    return map
  }, [locale])

  const currentSnippet = sessionSnippets[currentIdx] ?? null

  const answersRef = useRef(answers)
  const itemStartRef = useRef(itemStartTime)
  const currentSnippetRef = useRef(currentSnippet)
  const sessionSnippetsRef = useRef(sessionSnippets)
  useEffect(() => {
    answersRef.current = answers
    itemStartRef.current = itemStartTime
    currentSnippetRef.current = currentSnippet
    sessionSnippetsRef.current = sessionSnippets
  }, [answers, itemStartTime, currentSnippet, sessionSnippets])

  useEffect(() => {
    onRunningChange?.(phase === 'running')
  }, [phase, onRunningChange])

  const clampedMinutes = useMemo(() => {
    const parsed = Number.parseInt(minutesInput, 10)
    if (Number.isNaN(parsed)) return 15
    return Math.min(60, Math.max(5, parsed))
  }, [minutesInput])

  const candidatePool = useMemo(
    () => filterExamPool(snippets, preset),
    [snippets, preset],
  )

  const poolStats = useMemo(() => {
    const safeCount = candidatePool.filter((s) => !s.isVulnerable).length
    return {
      total: candidatePool.length,
      vulnerable: candidatePool.length - safeCount,
      safe: safeCount,
    }
  }, [candidatePool])

  const finishSession = useCallback(() => {
    const now = Date.now()
    const currentSnips = sessionSnippetsRef.current
    const currentAnswers = answersRef.current
    const activeSnip = currentSnippetRef.current
    const visitElapsed = Math.max(1, Math.round((now - itemStartRef.current) / 1000))

    const remainingSec = endAtMs
      ? Math.max(0, Math.round((endAtMs - now) / 1000))
      : secondsLeft
    const totalDuration = Math.max(1, sessionDurationLimitSec - remainingSec)

    const items = currentSnips.map((s) => {
      const ans = currentAnswers[s.id] ?? EMPTY_ANSWER
      const isActiveItem = activeSnip?.id === s.id
      const totalItemTime = isActiveItem
        ? ans.timeSpentSeconds + visitElapsed
        : ans.timeSpentSeconds

      const lineMatchScore = computeLineMatchScore(
        ans.selectedLines,
        s.vulnerableLines,
        s.isVulnerable,
      )
      const categoryCorrect = s.isVulnerable
        ? ans.selectedCategory === s.category
        : ans.selectedCategory === 'safe'

      return {
        snippetId: s.id,
        selectedLines: ans.selectedLines,
        selectedCategory: ans.selectedCategory,
        lineMatchScore,
        categoryCorrect,
        timeSpentSeconds: totalItemTime,
      }
    })

    const presetLabel =
      preset === 'short-track'
        ? 'Short Track'
        : preset === 'go-python-p0'
          ? 'Go + Python P0'
          : 'Full-Stack Mix'

    const result: MockInterviewResult = {
      id: `mock-${now}`,
      createdAt: new Date().toISOString(),
      presetName: presetLabel,
      durationSeconds: totalDuration,
      items,
    }

    addMockResult(result)
    setActiveResult(result)
    setExpandedSummaryId(currentSnips[0]?.id ?? null)
    setEndAtMs(null)
    setConfirmEarlyFinish(false)
    setPhase('summary')
  }, [addMockResult, endAtMs, preset, secondsLeft, sessionDurationLimitSec])

  // Independent deadline-driven timer (never resets on user clicks)
  useEffect(() => {
    if (phase !== 'running' || endAtMs === null) return
    const tick = () => {
      const next = Math.max(0, Math.ceil((endAtMs - Date.now()) / 1000))
      setSecondsLeft(next)
    }
    tick()
    const timer = window.setInterval(tick, 500)
    return () => window.clearInterval(timer)
  }, [phase, endAtMs])

  // Auto-finish cleanly when deadline hits zero
  useEffect(() => {
    if (phase === 'running' && endAtMs !== null && secondsLeft === 0) {
      finishSession()
    }
  }, [phase, endAtMs, secondsLeft, finishSession])

  const startSession = () => {
    if (candidatePool.length === 0) return
    const selected = buildExamSession({
      snippets,
      preset,
      limit: questionLimit,
      safeRatio,
    })
    const durationSec = clampedMinutes * 60
    const now = Date.now()
    setMinutesInput(String(clampedMinutes))
    setSessionSnippets(selected)
    setCurrentIdx(0)
    setAnswers({})
    setSessionDurationLimitSec(durationSec)
    setEndAtMs(now + durationSec * 1000)
    setSecondsLeft(durationSec)
    setItemStartTime(now)
    setActiveResult(null)
    setConfirmEarlyFinish(false)
    setPhase('running')
  }

  const recordCurrentTime = (snippetId: string) => {
    const elapsed = Math.max(1, Math.round((Date.now() - itemStartTime) / 1000))
    setAnswers((prev) => {
      const existing = prev[snippetId] ?? EMPTY_ANSWER
      return {
        ...prev,
        [snippetId]: {
          ...existing,
          timeSpentSeconds: existing.timeSpentSeconds + elapsed,
        },
      }
    })
    setItemStartTime(Date.now())
  }

  const jumpToTask = (targetIdx: number) => {
    if (currentSnippet && targetIdx !== currentIdx) {
      recordCurrentTime(currentSnippet.id)
    }
    setConfirmEarlyFinish(false)
    setCurrentIdx(targetIdx)
  }

  const handleNextOrFinish = () => {
    if (!currentSnippet) return
    if (currentIdx + 1 < sessionSnippets.length) {
      recordCurrentTime(currentSnippet.id)
      setConfirmEarlyFinish(false)
      setCurrentIdx((i) => i + 1)
    } else {
      finishSession()
    }
  }

  const formatTime = (sec: number) => {
    const m = Math.floor(sec / 60)
    const s = sec % 60
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
  }

  const openHistoryResult = (item: MockInterviewResult) => {
    setActiveResult(item)
    setExpandedSummaryId(item.items[0]?.snippetId ?? null)
    setPhase('summary')
  }

  if (phase === 'setup') {
    return (
      <div className="grid grid-cols-1 lg:grid-cols-12 lg:divide-x lg:divide-line">
        {/* Setup Left */}
        <div className="p-6 space-y-6 lg:col-span-7">
          <div>
            <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
              {t.mock.noHintsMode}
            </div>
            <h1 className="mt-1 text-xl font-semibold tracking-tight text-fg">
              {t.mock.simTitle}
            </h1>
            <p className="mt-1.5 text-xs leading-relaxed text-muted">
              {t.mock.simDesc}
            </p>
          </div>

          <div className="space-y-2.5">
            <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
              01 · {t.mock.profileLabel}
            </div>
            <div
              role="group"
              aria-label={t.mock.profileAria}
              className="grid grid-cols-1 border border-line divide-y divide-line sm:grid-cols-3 sm:divide-x sm:divide-y-0"
            >
              <button
                type="button"
                aria-pressed={preset === 'short-track'}
                onClick={() => setPreset('short-track')}
                className={`p-4 text-left transition ${
                  preset === 'short-track'
                    ? 'bg-surface border-t-2 border-t-accent'
                    : 'bg-canvas hover:bg-surface-2'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-fg">
                    Short Track
                  </span>
                  {preset === 'short-track' && (
                    <span className="font-mono text-[10px] uppercase text-accent">
                      
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs text-dim">
                  {t.mock.shortTrackDesc}
                </p>
              </button>

              <button
                type="button"
                aria-pressed={preset === 'go-python-p0'}
                onClick={() => setPreset('go-python-p0')}
                className={`p-4 text-left transition ${
                  preset === 'go-python-p0'
                    ? 'bg-surface border-t-2 border-t-accent'
                    : 'bg-canvas hover:bg-surface-2'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-fg">
                    Go + Python P0
                  </span>
                  {preset === 'go-python-p0' && (
                    <span className="font-mono text-[10px] uppercase text-accent">
                      
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs text-dim">
                  {t.mock.goPythonDesc}
                </p>
              </button>

              <button
                type="button"
                aria-pressed={preset === 'all-mix'}
                onClick={() => setPreset('all-mix')}
                className={`p-4 text-left transition ${
                  preset === 'all-mix'
                    ? 'bg-surface border-t-2 border-t-accent'
                    : 'bg-canvas hover:bg-surface-2'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-fg">
                    Full-Stack Mix
                  </span>
                  {preset === 'all-mix' && (
                    <span className="font-mono text-[10px] uppercase text-accent">
                      
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs text-dim">
                  {t.mock.fullMixDesc} {CATEGORIES.length} {t.mock.categoriesWord}.
                </p>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label
                htmlFor="exam-minutes-input"
                className="mb-1.5 block font-mono text-[11px] uppercase tracking-wider text-dim"
              >
                02 · {t.mock.limitLabel}
              </label>
              <input
                id="exam-minutes-input"
                type="number"
                min={5}
                max={60}
                value={minutesInput}
                onChange={(e) => setMinutesInput(e.target.value)}
                onBlur={() => setMinutesInput(String(clampedMinutes))}
                className="w-full border border-line bg-input px-3 py-2 font-mono text-sm text-fg outline-none focus:border-accent tabular-nums"
              />
            </div>

            <div>
              <label
                htmlFor="exam-question-limit"
                className="mb-1.5 block font-mono text-[11px] uppercase tracking-wider text-dim"
              >
                03 · {t.mock.tasksLabel}
              </label>
              <select
                id="exam-question-limit"
                value={questionLimit}
                onChange={(e) => setQuestionLimit(Number(e.target.value))}
                className="w-full border border-line bg-input px-3 py-2 font-mono text-sm text-fg outline-none focus:border-accent"
              >
                <option value={3}>3 {t.mock.tasksWord}</option>
                <option value={5}>5 {t.mock.tasksWord}</option>
                <option value={10}>10 {t.mock.tasksWord}</option>
                <option value={15}>15 {t.mock.tasksWord}</option>
                <option value={20}>20 {t.mock.tasksWord}</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="exam-safe-ratio"
                className="mb-1.5 block font-mono text-[11px] uppercase tracking-wider text-dim"
              >
                04 · {t.mock.safeCounterpartsLabel}
              </label>
              <select
                id="exam-safe-ratio"
                value={safeRatio}
                onChange={(e) => setSafeRatio(Number(e.target.value))}
                className="w-full border border-line bg-input px-3 py-2 font-mono text-sm text-fg outline-none focus:border-accent"
              >
                <option value={0}>0% ({t.mock.safe0})</option>
                <option value={0.2}>~20% ({t.mock.safe20})</option>
                <option value={0.3}>~30% ({t.mock.safe30})</option>
              </select>
            </div>
          </div>

          <div className="font-mono text-xs text-dim tabular-nums">
            {t.mock.poolLabel} {poolStats.total} {t.mock.casesWord} ({poolStats.vulnerable} {t.mock.vulnerableWord} +{' '}
            {poolStats.safe} {t.mock.safeWord})
          </div>

          <button
            type="button"
            onClick={startSession}
            disabled={candidatePool.length === 0}
            className="bg-accent px-6 py-2.5 text-xs font-semibold uppercase tracking-wider text-canvas transition hover:bg-accent-hover disabled:opacity-40"
          >
            {t.mock.startExam}
          </button>
        </div>

        {/* History Right */}
        <div className="lg:col-span-5">
          <div className="border-b border-line bg-surface-2 px-5 py-3 font-mono text-[11px] uppercase tracking-wider text-dim tabular-nums">
            {t.mock.historyTitle} ({mockHistory.length}) · {t.mock.historyHint}
          </div>

          {mockHistory.length === 0 ? (
            <div className="p-8 text-xs text-faint">
              {t.mock.noExams}
            </div>
          ) : (
            <div className="max-h-[520px] overflow-y-auto divide-y divide-line">
              {mockHistory.map((item) => {
                const avgLines = Math.round(
                  (item.items.reduce((acc, i) => acc + i.lineMatchScore, 0) /
                    Math.max(1, item.items.length)) *
                    100,
                )
                const catHits = item.items.filter((i) => i.categoryCorrect).length
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => openHistoryResult(item)}
                    aria-label={`${t.mock.openResultAria} ${item.presetName} ${t.mock.fromWord} ${new Date(item.createdAt).toLocaleDateString(locale === 'ru' ? 'ru-RU' : 'en-US')}`}
                    className="grid w-full grid-cols-12 items-center px-5 py-3 text-left text-xs tabular-nums transition hover:bg-surface"
                  >
                    <div className="col-span-5">
                      <div className="font-medium text-fg">
                        {item.presetName}
                      </div>
                      <div className="font-mono text-[11px] text-faint">
                        {new Date(item.createdAt).toLocaleDateString(locale === 'ru' ? 'ru-RU' : 'en-US')}
                      </div>
                    </div>
                    <div className="col-span-3 font-mono text-mint">
                      L {avgLines}%
                    </div>
                    <div className="col-span-2 font-mono text-accent">
                      {catHits}/{item.items.length}
                    </div>
                    <div className="col-span-2 text-right font-mono text-dim">
                      {formatTime(item.durationSeconds)}
                    </div>
                  </button>
                )
              })}
            </div>
          )}
        </div>
      </div>
    )
  }

  if (phase === 'running' && currentSnippet) {
    const currentAns = answers[currentSnippet.id] ?? EMPTY_ANSWER
    const unansweredCount = sessionSnippets.filter((s) => {
      const a = answers[s.id]
      return !a?.selectedCategory
    }).length

    return (
      <div>
        {/* Exam Top Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-surface-2 px-5 py-2.5">
          <div className="flex flex-wrap items-center gap-3">
            <div
              role="group"
              aria-label={t.mock.taskSwitchAria}
              className="flex flex-wrap border border-line divide-x divide-line"
            >
              {sessionSnippets.map((s, idx) => {
                const ans = answers[s.id]
                const touched =
                  (ans?.selectedLines.length ?? 0) > 0 ||
                  Boolean(ans?.selectedCategory)
                const isCur = idx === currentIdx
                return (
                  <button
                    key={s.id}
                    type="button"
                    aria-current={isCur ? 'step' : undefined}
                    aria-label={`${t.mock.taskAria} ${idx + 1}${touched ? ` (${t.mock.hasAnswer})` : ''}`}
                    onClick={() => jumpToTask(idx)}
                    className={`flex items-center gap-1.5 px-3 py-1 font-mono text-xs tabular-nums transition ${
                      isCur
                        ? 'bg-accent font-semibold text-canvas'
                        : touched
                          ? 'bg-input text-mint'
                          : 'bg-canvas text-dim hover:text-fg'
                    }`}
                  >
                    <span>{String(idx + 1).padStart(2, '0')}</span>
                  </button>
                )
              })}
            </div>

            <span
              className={`border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                LANGUAGES[currentSnippet.language].badgeClass
              }`}
            >
              {LANGUAGES[currentSnippet.language].shortLabel}
            </span>
            <span className="text-sm font-medium text-fg">
              {t.mock.taskLabel} {String(currentIdx + 1).padStart(2, '0')} ·{' '}
              <span className="text-muted">
                {t.mock.taintFlow}
              </span>
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span
              role={secondsLeft < 60 ? 'status' : undefined}
              aria-live={secondsLeft < 60 ? 'polite' : undefined}
              aria-label={`${t.mock.timeLeftAria} ${formatTime(secondsLeft)}`}
              className={`border px-3 py-1 font-mono text-sm font-semibold tabular-nums ${
                secondsLeft < 60
                  ? 'border-coral bg-coral/10 text-coral'
                  : 'border-line bg-canvas text-fg'
              }`}
            >
              {formatTime(secondsLeft)}
            </span>

            {currentIdx + 1 < sessionSnippets.length && (
              confirmEarlyFinish ? (
                <div className="flex items-center gap-1.5 border border-coral/40 bg-canvas px-2.5 py-1 text-xs">
                  <span className="text-coral">
                    {t.mock.unansweredPrompt} {unansweredCount}. {t.mock.submitPrompt}
                  </span>
                  <button
                    type="button"
                    onClick={finishSession}
                    className="font-semibold text-coral underline"
                  >
                    {t.common.yes}
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmEarlyFinish(false)}
                    className="text-muted hover:text-fg"
                  >
                    {t.common.no}
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    if (unansweredCount > 0) {
                      setConfirmEarlyFinish(true)
                    } else {
                      finishSession()
                    }
                  }}
                  className="border border-line-strong bg-surface px-3 py-1.5 text-xs font-medium text-fg-soft hover:border-accent"
                >
                  {t.mock.submitExam}
                </button>
              )
            )}

            <button
              type="button"
              onClick={handleNextOrFinish}
              className="bg-accent px-4 py-1.5 text-xs font-semibold text-canvas hover:bg-accent-hover"
            >
              {currentIdx + 1 < sessionSnippets.length
                ? t.mock.next
                : t.mock.finishExam}
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="grid grid-cols-1 lg:grid-cols-12 lg:divide-x lg:divide-line">
          <div className="p-5 lg:col-span-8">
            <CodeViewer
              code={currentSnippet.code}
              language={LANGUAGES[currentSnippet.language].shikiLang}
              languageLabel={LANGUAGES[currentSnippet.language].shortLabel}
              interactive
              selectedLines={currentAns.selectedLines}
              onChangeSelectedLines={(lines) =>
                setAnswers((prev) => ({
                  ...prev,
                  [currentSnippet.id]: {
                    ...(prev[currentSnippet.id] ?? EMPTY_ANSWER),
                    selectedLines: lines,
                  },
                }))
              }
            />
          </div>

          <div className="divide-y divide-line lg:col-span-4">
            <div className="p-5 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-wider text-dim">
                  01 · {t.mock.markedLines}
                </span>
                {currentAns.selectedLines.length > 0 && (
                  <button
                    type="button"
                    onClick={() =>
                      setAnswers((prev) => ({
                        ...prev,
                        [currentSnippet.id]: {
                          ...(prev[currentSnippet.id] ?? EMPTY_ANSWER),
                          selectedLines: [],
                        },
                      }))
                    }
                    className="text-[11px] text-dim underline decoration-line-strong underline-offset-4 hover:text-fg"
                  >
                    {t.mock.clearLines}
                  </button>
                )}
              </div>
              <div className="font-mono text-xs text-accent tabular-nums">
                {currentAns.selectedLines.length > 0
                  ? currentAns.selectedLines.map((l) => `L${l}`).join(', ')
                  : t.mock.notMarked}
              </div>
            </div>

            <div className="p-5 space-y-3">
              <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
                02 · {t.mock.vulnClass}
              </div>
              <CategoryPicker
                value={currentAns.selectedCategory ?? ''}
                onChange={(val) =>
                  setAnswers((prev) => {
                    const prevAns = prev[currentSnippet.id] ?? EMPTY_ANSWER
                    return {
                      ...prev,
                      [currentSnippet.id]: {
                        ...prevAns,
                        selectedCategory: val === '' ? null : val,
                        selectedLines: val === 'safe' ? [] : prevAns.selectedLines,
                      },
                    }
                  })
                }
              />
            </div>
          </div>
        </div>
      </div>
    )
  }

  const summaryItems = activeResult?.items ?? []
  const avgLines = summaryItems.length
    ? Math.round(
        (summaryItems.reduce((acc, i) => acc + i.lineMatchScore, 0) /
          summaryItems.length) *
          100,
      )
    : 0
  const catHits = summaryItems.filter((i) => i.categoryCorrect).length
  const safeBreakdown = summaryItems.reduce(
    (acc, i) => {
      const s = snippetsById.get(i.snippetId)
      if (s && !s.isVulnerable) {
        acc.total += 1
        if (i.categoryCorrect) acc.correct += 1
      }
      return acc
    },
    { total: 0, correct: 0 },
  )

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line bg-surface-2 px-6 py-4">
        <div>
          <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
            {activeResult?.presetName ?? t.mock.examWord} ·{' '}
            {activeResult
              ? new Date(activeResult.createdAt).toLocaleString(locale === 'ru' ? 'ru-RU' : 'en-US')
              : ''}
          </div>
          <h1 className="mt-0.5 text-lg font-semibold text-fg">
            {t.mock.resultsTitle}
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-5">
          {activeResult && (
            <div className="flex flex-wrap items-center gap-4 font-mono text-xs tabular-nums">
              <span className="text-mint">{t.mock.linesShort} {avgLines}%</span>
              <span className="text-accent">
                {t.mock.classesShort} {catHits}/{summaryItems.length}
              </span>
              {safeBreakdown.total > 0 && (
                <span className="text-fg-soft">
                  {t.mock.counterpartsShort} {safeBreakdown.correct}/{safeBreakdown.total}
                </span>
              )}
              <span className="text-dim">
                {t.mock.timeShort} {formatTime(activeResult.durationSeconds)}
              </span>
            </div>
          )}

          <button
            type="button"
            onClick={() => setPhase('setup')}
            className="border border-line-strong bg-surface px-4 py-2 text-xs font-medium text-fg hover:border-accent"
          >
            {t.mock.newExam}
          </button>
        </div>
      </div>

      {activeResult && (
        <div className="divide-y divide-line">
          {activeResult.items.map((item, idx) => {
            const snippet = snippetsById.get(item.snippetId)
            if (!snippet) {
              return (
                <div
                  key={item.snippetId}
                  className="px-6 py-4 font-mono text-xs text-dim"
                >
                  {String(idx + 1).padStart(2, '0')} · {t.mock.snippetDeleted} ({item.snippetId}) {t.mock.wasDeleted}
                </div>
              )
            }
            const isOpen = expandedSummaryId === snippet.id
            const userCatLabel =
              item.selectedCategory === 'safe'
                ? t.common.safeCode
                : item.selectedCategory
                  ? localizedCategoryMap[item.selectedCategory]?.shortName
                  : t.common.notSelected
            const expectedLabel = snippet.isVulnerable
              ? localizedCategoryMap[snippet.category]?.shortName
              : t.common.safeCode

            return (
              <div key={snippet.id} className="bg-canvas">
                <button
                  type="button"
                  aria-expanded={isOpen}
                  aria-controls={`summary-panel-${snippet.id}`}
                  onClick={() =>
                    setExpandedSummaryId(isOpen ? null : snippet.id)
                  }
                  className="grid w-full grid-cols-12 items-center gap-2 px-6 py-4 text-left text-xs transition hover:bg-surface-2"
                >
                  <span className="col-span-1 font-mono text-faint tabular-nums">
                    {String(idx + 1).padStart(2, '0')}
                  </span>
                  <span className="col-span-5 font-medium text-fg">
                    {snippet.title}
                  </span>
                  <span
                    className={`col-span-2 font-mono tabular-nums ${
                      item.lineMatchScore >= 0.8
                        ? 'text-mint'
                        : item.lineMatchScore > 0
                          ? 'text-accent'
                          : 'text-coral'
                    }`}
                  >
                    {t.mock.linesShort} {Math.round(item.lineMatchScore * 100)}%
                  </span>
                  <span
                    className={`col-span-3 font-mono ${
                      item.categoryCorrect ? 'text-mint' : 'text-coral'
                    }`}
                  >
                    {expectedLabel}
                  </span>
                  <span className="col-span-1 text-right font-mono text-dim">
                    {isOpen ? '−' : '+'}
                  </span>
                </button>

                {isOpen && (
                  <div
                    id={`summary-panel-${snippet.id}`}
                    className="grid grid-cols-1 gap-5 border-t border-line bg-surface-2 p-6 lg:grid-cols-12"
                  >
                    <div className="space-y-3 lg:col-span-7">
                      <div className="flex flex-wrap gap-4 border border-line bg-canvas px-3.5 py-2 font-mono text-[11px] tabular-nums">
                        <span>
                          <span className="text-dim">{t.mock.userAnswer} </span>
                          <span
                            className={
                              item.categoryCorrect ? 'text-mint' : 'text-coral'
                            }
                          >
                            {userCatLabel}
                          </span>{' '}
                          <span className="text-dim">
                            (
                            {item.selectedLines.length > 0
                              ? item.selectedLines.map((l) => `L${l}`).join(', ')
                              : t.mock.notMarkedLines}
                            )
                          </span>
                        </span>
                        <span>
                          <span className="text-dim">{t.mock.reference} </span>
                          <span className="text-mint">{expectedLabel}</span>{' '}
                          <span className="text-dim">
                            (
                            {snippet.vulnerableLines.length > 0
                              ? snippet.vulnerableLines.map((l) => `L${l}`).join(', ')
                              : t.mock.noVulnLines}
                            )
                          </span>
                        </span>
                        <span className="ml-auto text-dim">
                          {formatTime(item.timeSpentSeconds)}
                        </span>
                      </div>

                      <CodeViewer
                        code={snippet.code}
                        language={LANGUAGES[snippet.language].shikiLang}
                        selectedLines={item.selectedLines}
                        revealedVulnerableLines={snippet.vulnerableLines}
                        showReveal
                      />
                    </div>
                    <div className="space-y-4 text-xs leading-relaxed text-fg-soft lg:col-span-5">
                      <div>
                        <div className="mb-1 font-mono text-[11px] uppercase text-dim">
                          Root Cause
                        </div>
                        <p>{snippet.explanation.rootCause}</p>
                      </div>
                      <div>
                        <div className="mb-1 font-mono text-[11px] uppercase text-dim">
                          {t.mock.exploitation}
                        </div>
                        <p>{snippet.explanation.exploitation}</p>
                      </div>
                      <div>
                        <div className="mb-1 font-mono text-[11px] uppercase text-mint">
                          {t.mock.patch}
                        </div>
                        <CodeViewer
                          code={snippet.explanation.fixCode}
                          language={LANGUAGES[snippet.language].shikiLang}
                        />
                        <p className="mt-2 text-muted">
                          {snippet.explanation.fixNotes}
                        </p>
                      </div>
                      <div>
                        <div className="mb-1 font-mono text-[11px] uppercase text-accent">
                          {t.mock.checklist}
                        </div>
                        <ol className="space-y-1">
                          {snippet.explanation.interviewChecklist.map((chk, i) => (
                            <li key={i} className="flex items-start gap-2">
                              <span className="font-mono text-[11px] text-faint">
                                {String(i + 1).padStart(2, '0')}
                              </span>
                              <span>{chk}</span>
                            </li>
                          ))}
                        </ol>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
