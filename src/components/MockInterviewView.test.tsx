import { act, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { STARTER_SNIPPETS } from '../data/sampleSnippets'
import { useLocaleStore } from '../i18n'
import { MockInterviewView } from './MockInterviewView'
import { useAppStore } from '../store/useAppStore'

vi.mock('../lib/highlighter', () => ({
  tokenizeCode: vi.fn().mockResolvedValue([]),
}))

const pool = STARTER_SNIPPETS.slice(0, 6)

function resetStore() {
  useAppStore.setState({ progress: {}, customSnippets: [], mockHistory: [], settings: { hideCategoryInPractice: true } })
  useLocaleStore.setState({ locale: 'en' })
}

describe('MockInterviewView timer', () => {
  beforeEach(() => {
    resetStore()
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-01T12:00:00Z'))
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('records a finished session with non-zero duration and per-item time', () => {
    render(<MockInterviewView snippets={pool} />)

    // Start the exam (default 15 min, 5 questions).
    fireEvent.click(screen.getByRole('button', { name: /start exam/i }))

    // Advance 30 seconds of session time.
    act(() => {
      vi.advanceTimersByTime(30_000)
    })

    // Finish via the top-bar button (may prompt if unanswered; confirm if asked).
    const finishBtn = screen.queryByRole('button', { name: /submit exam/i })
    expect(finishBtn).toBeTruthy()
    fireEvent.click(finishBtn!)

    // If a confirm prompt appears, accept it.
    const yes = screen.queryByRole('button', { name: /^yes$/i })
    if (yes) fireEvent.click(yes)

    const history = useAppStore.getState().mockHistory
    expect(history).toHaveLength(1)
    expect(history[0].durationSeconds).toBeGreaterThan(0)
    expect(history[0].items.length).toBeGreaterThan(0)
    // The active item accumulated at least the 30s visit.
    const maxItemTime = Math.max(...history[0].items.map((i) => i.timeSpentSeconds))
    expect(maxItemTime).toBeGreaterThanOrEqual(30)
  })

  it('auto-finishes when the deadline reaches zero', () => {
    render(<MockInterviewView snippets={pool} />)
    fireEvent.click(screen.getByRole('button', { name: /start exam/i }))

    // Advance past the full 15-minute limit.
    act(() => {
      vi.advanceTimersByTime(15 * 60 * 1000 + 1000)
    })

    const history = useAppStore.getState().mockHistory
    expect(history).toHaveLength(1)
    expect(history[0].durationSeconds).toBeGreaterThanOrEqual(15 * 60)
  })
})