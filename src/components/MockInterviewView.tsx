import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { CATEGORIES, CATEGORY_MAP, LANGUAGES } from '../data/categories'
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
  const [itemStartTime, setItemStartTime] = useState(Date.now())
  const [confirmEarlyFinish, setConfirmEarlyFinish] = useState(false)

  const [answers, setAnswers] = useState<Record<string, AnswerDraft>>({})

  const [activeResult, setActiveResult] = useState<MockInterviewResult | null>(null)
  const [expandedSummaryId, setExpandedSummaryId] = useState<string | null>(null)

  const snippetsById = useMemo(
    () => new Map(snippets.map((s) => [s.id, s])),
    [snippets],
  )

  const currentSnippet = sessionSnippets[currentIdx] ?? null

  const answersRef = useRef(answers)
  answersRef.current = answers
  const itemStartRef = useRef(itemStartTime)
  itemStartRef.current = itemStartTime
  const currentSnippetRef = useRef(currentSnippet)
  currentSnippetRef.current = currentSnippet
  const sessionSnippetsRef = useRef(sessionSnippets)
  sessionSnippetsRef.current = sessionSnippets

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
      <div className="grid grid-cols-1 lg:grid-cols-12 lg:divide-x lg:divide-[#242424]">
        {/* Setup Left */}
        <div className="p-6 space-y-6 lg:col-span-7">
          <div>
            <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
              Режим проверки без подсказок
            </div>
            <h1 className="mt-1 text-xl font-semibold tracking-tight text-[#FFFFFF]">
              Симуляция AppSec-собеседования
            </h1>
            <p className="mt-1.5 text-xs leading-relaxed text-[#A0A0A0]">
              Таймер на всю сессию, свободное переключение между задачами до
              сдачи, итоговый разбор открывается после завершения. Названия
              задач скрыты во время прохождения.
            </p>
          </div>

          <div className="space-y-2.5">
            <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
              01 · Профиль сессии
            </div>
            <div
              role="group"
              aria-label="Выбор профиля экзаменационной сессии"
              className="grid grid-cols-1 border border-[#242424] divide-y divide-[#242424] sm:grid-cols-3 sm:divide-x sm:divide-y-0"
            >
              <button
                type="button"
                aria-pressed={preset === 'short-track'}
                onClick={() => setPreset('short-track')}
                className={`p-4 text-left transition ${
                  preset === 'short-track'
                    ? 'bg-[#161616] border-t-2 border-t-[#FFC799]'
                    : 'bg-[#101010] hover:bg-[#141414]'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-[#FFFFFF]">
                    Short Track
                  </span>
                  {preset === 'short-track' && (
                    <span className="font-mono text-[10px] uppercase text-[#FFC799]">
                      Выбран
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs text-[#7E7E7E]">
                  80% Go/Python + 20% PHP/JS · темы P0 и P1 без редких стеков.
                </p>
              </button>

              <button
                type="button"
                aria-pressed={preset === 'go-python-p0'}
                onClick={() => setPreset('go-python-p0')}
                className={`p-4 text-left transition ${
                  preset === 'go-python-p0'
                    ? 'bg-[#161616] border-t-2 border-t-[#FFC799]'
                    : 'bg-[#101010] hover:bg-[#141414]'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-[#FFFFFF]">
                    Go + Python P0
                  </span>
                  {preset === 'go-python-p0' && (
                    <span className="font-mono text-[10px] uppercase text-[#FFC799]">
                      Выбран
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs text-[#7E7E7E]">
                  Только Go и Python по обязательным P0-темам и GenAI Security.
                </p>
              </button>

              <button
                type="button"
                aria-pressed={preset === 'all-mix'}
                onClick={() => setPreset('all-mix')}
                className={`p-4 text-left transition ${
                  preset === 'all-mix'
                    ? 'bg-[#161616] border-t-2 border-t-[#FFC799]'
                    : 'bg-[#101010] hover:bg-[#141414]'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-[#FFFFFF]">
                    Full-Stack Mix
                  </span>
                  {preset === 'all-mix' && (
                    <span className="font-mono text-[10px] uppercase text-[#FFC799]">
                      Выбран
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs text-[#7E7E7E]">
                  Случайная выборка по всем языкам и {CATEGORIES.length} категориям.
                </p>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label
                htmlFor="exam-minutes-input"
                className="mb-1.5 block font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]"
              >
                02 · Лимит (5–60 мин)
              </label>
              <input
                id="exam-minutes-input"
                type="number"
                min={5}
                max={60}
                value={minutesInput}
                onChange={(e) => setMinutesInput(e.target.value)}
                onBlur={() => setMinutesInput(String(clampedMinutes))}
                className="w-full border border-[#242424] bg-[#1C1C1C] px-3 py-2 font-mono text-sm text-[#FFFFFF] outline-none focus:border-[#FFC799] tabular-nums"
              />
            </div>

            <div>
              <label
                htmlFor="exam-question-limit"
                className="mb-1.5 block font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]"
              >
                03 · Задач (макс.)
              </label>
              <select
                id="exam-question-limit"
                value={questionLimit}
                onChange={(e) => setQuestionLimit(Number(e.target.value))}
                className="w-full border border-[#242424] bg-[#1C1C1C] px-3 py-2 font-mono text-sm text-[#FFFFFF] outline-none focus:border-[#FFC799]"
              >
                <option value={3}>3 задачи</option>
                <option value={5}>5 задач</option>
                <option value={10}>10 задач</option>
                <option value={15}>15 задач</option>
                <option value={20}>20 задач</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="exam-safe-ratio"
                className="mb-1.5 block font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]"
              >
                04 · Безопасные двойники
              </label>
              <select
                id="exam-safe-ratio"
                value={safeRatio}
                onChange={(e) => setSafeRatio(Number(e.target.value))}
                className="w-full border border-[#242424] bg-[#1C1C1C] px-3 py-2 font-mono text-sm text-[#FFFFFF] outline-none focus:border-[#FFC799]"
              >
                <option value={0}>0% (только с багами)</option>
                <option value={0.2}>~20% (рекомендуется)</option>
                <option value={0.3}>~30% (сложный фильтр)</option>
              </select>
            </div>
          </div>

          <div className="font-mono text-xs text-[#7E7E7E] tabular-nums">
            В пуле: {poolStats.total} кейсов ({poolStats.vulnerable} уязвимых +{' '}
            {poolStats.safe} безопасных двойников)
          </div>

          <button
            type="button"
            onClick={startSession}
            disabled={candidatePool.length === 0}
            className="bg-[#FFC799] px-6 py-2.5 text-xs font-semibold uppercase tracking-wider text-[#101010] transition hover:bg-[#FFCFA8] disabled:opacity-40"
          >
            Начать экзамен →
          </button>
        </div>

        {/* History Right */}
        <div className="lg:col-span-5">
          <div className="border-b border-[#242424] bg-[#141414] px-5 py-3 font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E] tabular-nums">
            Журнал попыток ({mockHistory.length}) · клик для разбора
          </div>

          {mockHistory.length === 0 ? (
            <div className="p-8 text-xs text-[#505050]">
              Завершённых экзаменов пока нет. Результаты сохраняются в localStorage.
            </div>
          ) : (
            <div className="max-h-[520px] overflow-y-auto divide-y divide-[#242424]">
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
                    aria-label={`Открыть разбор экзамена ${item.presetName} от ${new Date(item.createdAt).toLocaleDateString('ru-RU')}`}
                    className="grid w-full grid-cols-12 items-center px-5 py-3 text-left text-xs tabular-nums transition hover:bg-[#161616]"
                  >
                    <div className="col-span-5">
                      <div className="font-medium text-[#FFFFFF]">
                        {item.presetName}
                      </div>
                      <div className="font-mono text-[11px] text-[#505050]">
                        {new Date(item.createdAt).toLocaleDateString('ru-RU')}
                      </div>
                    </div>
                    <div className="col-span-3 font-mono text-[#99FFE4]">
                      L {avgLines}%
                    </div>
                    <div className="col-span-2 font-mono text-[#FFC799]">
                      {catHits}/{item.items.length}
                    </div>
                    <div className="col-span-2 text-right font-mono text-[#7E7E7E]">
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
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] bg-[#141414] px-5 py-2.5">
          <div className="flex flex-wrap items-center gap-3">
            <div
              role="group"
              aria-label="Переключение между задачами экзамена"
              className="flex flex-wrap border border-[#242424] divide-x divide-[#242424]"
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
                    aria-label={`Задача ${idx + 1}${touched ? ' (есть ответ)' : ''}`}
                    onClick={() => jumpToTask(idx)}
                    className={`flex items-center gap-1.5 px-3 py-1 font-mono text-xs tabular-nums transition ${
                      isCur
                        ? 'bg-[#FFC799] font-semibold text-[#101010]'
                        : touched
                          ? 'bg-[#1C1C1C] text-[#99FFE4]'
                          : 'bg-[#101010] text-[#7E7E7E] hover:text-[#FFFFFF]'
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
            <span className="text-sm font-medium text-[#FFFFFF]">
              Задача {String(currentIdx + 1).padStart(2, '0')} ·{' '}
              <span className="text-[#A0A0A0]">
                Проверьте поток данных (taint flow) от источника до sink
              </span>
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span
              role={secondsLeft < 60 ? 'status' : undefined}
              aria-live={secondsLeft < 60 ? 'polite' : undefined}
              aria-label={`Оставшееся время ${formatTime(secondsLeft)}`}
              className={`border px-3 py-1 font-mono text-sm font-semibold tabular-nums ${
                secondsLeft < 60
                  ? 'border-[#FF8080] bg-[#FF8080]/10 text-[#FF8080]'
                  : 'border-[#242424] bg-[#101010] text-[#FFFFFF]'
              }`}
            >
              {formatTime(secondsLeft)}
            </span>

            {currentIdx + 1 < sessionSnippets.length && (
              confirmEarlyFinish ? (
                <div className="flex items-center gap-1.5 border border-[#FF8080]/40 bg-[#101010] px-2.5 py-1 text-xs">
                  <span className="text-[#FF8080]">
                    Не заполнено: {unansweredCount}. Сдать?
                  </span>
                  <button
                    type="button"
                    onClick={finishSession}
                    className="font-semibold text-[#FF8080] underline"
                  >
                    Да
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmEarlyFinish(false)}
                    className="text-[#A0A0A0] hover:text-[#FFFFFF]"
                  >
                    Нет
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
                  className="border border-[#343434] bg-[#161616] px-3 py-1.5 text-xs font-medium text-[#EBEBEB] hover:border-[#FFC799]"
                >
                  Сдать экзамен
                </button>
              )
            )}

            <button
              type="button"
              onClick={handleNextOrFinish}
              className="bg-[#FFC799] px-4 py-1.5 text-xs font-semibold text-[#101010] hover:bg-[#FFCFA8]"
            >
              {currentIdx + 1 < sessionSnippets.length
                ? 'Следующая →'
                : 'Завершить экзамен'}
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="grid grid-cols-1 lg:grid-cols-12 lg:divide-x lg:divide-[#242424]">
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

          <div className="divide-y divide-[#242424] lg:col-span-4">
            <div className="p-5 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
                  01 · Отмеченные строки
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
                    className="text-[11px] text-[#7E7E7E] underline decoration-[#343434] underline-offset-4 hover:text-[#FFFFFF]"
                  >
                    Снять строки
                  </button>
                )}
              </div>
              <div className="font-mono text-xs text-[#FFC799] tabular-nums">
                {currentAns.selectedLines.length > 0
                  ? currentAns.selectedLines.map((l) => `L${l}`).join(', ')
                  : 'Не отмечены (оставьте пустым для безопасного кода)'}
              </div>
            </div>

            <div className="p-5 space-y-3">
              <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
                02 · Класс уязвимости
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
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#242424] bg-[#141414] px-6 py-4">
        <div>
          <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
            {activeResult?.presetName ?? 'Экзамен'} ·{' '}
            {activeResult
              ? new Date(activeResult.createdAt).toLocaleString('ru-RU')
              : ''}
          </div>
          <h1 className="mt-0.5 text-lg font-semibold text-[#FFFFFF]">
            Итоги экзамена
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-5">
          {activeResult && (
            <div className="flex flex-wrap items-center gap-4 font-mono text-xs tabular-nums">
              <span className="text-[#99FFE4]">Строки: {avgLines}%</span>
              <span className="text-[#FFC799]">
                Классы: {catHits}/{summaryItems.length}
              </span>
              {safeBreakdown.total > 0 && (
                <span className="text-[#EBEBEB]">
                  Двойники: {safeBreakdown.correct}/{safeBreakdown.total}
                </span>
              )}
              <span className="text-[#7E7E7E]">
                Время: {formatTime(activeResult.durationSeconds)}
              </span>
            </div>
          )}

          <button
            type="button"
            onClick={() => setPhase('setup')}
            className="border border-[#343434] bg-[#161616] px-4 py-2 text-xs font-medium text-[#FFFFFF] hover:border-[#FFC799]"
          >
            Новый экзамен
          </button>
        </div>
      </div>

      {activeResult && (
        <div className="divide-y divide-[#242424]">
          {activeResult.items.map((item, idx) => {
            const snippet = snippetsById.get(item.snippetId)
            if (!snippet) {
              return (
                <div
                  key={item.snippetId}
                  className="px-6 py-4 font-mono text-xs text-[#7E7E7E]"
                >
                  {String(idx + 1).padStart(2, '0')} · Сниппет ({item.snippetId}) был
                  удалён из базы.
                </div>
              )
            }
            const isOpen = expandedSummaryId === snippet.id
            const userCatLabel =
              item.selectedCategory === 'safe'
                ? 'Код безопасен'
                : item.selectedCategory
                  ? CATEGORY_MAP[item.selectedCategory]?.shortName
                  : 'Не выбран'
            const expectedLabel = snippet.isVulnerable
              ? CATEGORY_MAP[snippet.category]?.shortName
              : 'Код безопасен'

            return (
              <div key={snippet.id} className="bg-[#101010]">
                <button
                  type="button"
                  aria-expanded={isOpen}
                  aria-controls={`summary-panel-${snippet.id}`}
                  onClick={() =>
                    setExpandedSummaryId(isOpen ? null : snippet.id)
                  }
                  className="grid w-full grid-cols-12 items-center gap-2 px-6 py-4 text-left text-xs transition hover:bg-[#141414]"
                >
                  <span className="col-span-1 font-mono text-[#505050] tabular-nums">
                    {String(idx + 1).padStart(2, '0')}
                  </span>
                  <span className="col-span-5 font-medium text-[#FFFFFF]">
                    {snippet.title}
                  </span>
                  <span
                    className={`col-span-2 font-mono tabular-nums ${
                      item.lineMatchScore >= 0.8
                        ? 'text-[#99FFE4]'
                        : item.lineMatchScore > 0
                          ? 'text-[#FFC799]'
                          : 'text-[#FF8080]'
                    }`}
                  >
                    Строки: {Math.round(item.lineMatchScore * 100)}%
                  </span>
                  <span
                    className={`col-span-3 font-mono ${
                      item.categoryCorrect ? 'text-[#99FFE4]' : 'text-[#FF8080]'
                    }`}
                  >
                    {expectedLabel}
                  </span>
                  <span className="col-span-1 text-right font-mono text-[#7E7E7E]">
                    {isOpen ? '−' : '+'}
                  </span>
                </button>

                {isOpen && (
                  <div
                    id={`summary-panel-${snippet.id}`}
                    className="grid grid-cols-1 gap-5 border-t border-[#242424] bg-[#141414] p-6 lg:grid-cols-12"
                  >
                    <div className="space-y-3 lg:col-span-7">
                      <div className="flex flex-wrap gap-4 border border-[#242424] bg-[#101010] px-3.5 py-2 font-mono text-[11px] tabular-nums">
                        <span>
                          <span className="text-[#7E7E7E]">Ваш ответ: </span>
                          <span
                            className={
                              item.categoryCorrect ? 'text-[#99FFE4]' : 'text-[#FF8080]'
                            }
                          >
                            {userCatLabel}
                          </span>{' '}
                          <span className="text-[#7E7E7E]">
                            (
                            {item.selectedLines.length > 0
                              ? item.selectedLines.map((l) => `L${l}`).join(', ')
                              : 'строки не отмечены'}
                            )
                          </span>
                        </span>
                        <span>
                          <span className="text-[#7E7E7E]">Эталон: </span>
                          <span className="text-[#99FFE4]">{expectedLabel}</span>{' '}
                          <span className="text-[#7E7E7E]">
                            (
                            {snippet.vulnerableLines.length > 0
                              ? snippet.vulnerableLines.map((l) => `L${l}`).join(', ')
                              : 'без уязвимых строк'}
                            )
                          </span>
                        </span>
                        <span className="ml-auto text-[#7E7E7E]">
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
                    <div className="space-y-4 text-xs leading-relaxed text-[#EBEBEB] lg:col-span-5">
                      <div>
                        <div className="mb-1 font-mono text-[11px] uppercase text-[#7E7E7E]">
                          Root Cause
                        </div>
                        <p>{snippet.explanation.rootCause}</p>
                      </div>
                      <div>
                        <div className="mb-1 font-mono text-[11px] uppercase text-[#7E7E7E]">
                          Эксплуатация / PoC
                        </div>
                        <p>{snippet.explanation.exploitation}</p>
                      </div>
                      <div>
                        <div className="mb-1 font-mono text-[11px] uppercase text-[#99FFE4]">
                          Патч
                        </div>
                        <CodeViewer
                          code={snippet.explanation.fixCode}
                          language={LANGUAGES[snippet.language].shikiLang}
                        />
                        <p className="mt-2 text-[#A0A0A0]">
                          {snippet.explanation.fixNotes}
                        </p>
                      </div>
                      <div>
                        <div className="mb-1 font-mono text-[11px] uppercase text-[#FFC799]">
                          Что проговорить интервьюеру
                        </div>
                        <ol className="space-y-1">
                          {snippet.explanation.interviewChecklist.map((chk, i) => (
                            <li key={i} className="flex items-start gap-2">
                              <span className="font-mono text-[11px] text-[#505050]">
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
