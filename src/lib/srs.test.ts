import { describe, expect, it } from 'vitest'
import { computeLineMatchScore, computeNextReview, isDueForReview } from './srs'

describe('SRS and line matching', () => {
  it('computes exact and partial line match scores', () => {
    expect(computeLineMatchScore([17, 18], [17, 18], true)).toBe(1)
    expect(computeLineMatchScore([17], [17, 18], true)).toBe(0.5)
    expect(computeLineMatchScore([], [17, 18], true)).toBe(0)
    expect(computeLineMatchScore([], [], false)).toBe(1)
    expect(computeLineMatchScore([5], [], false)).toBe(0)
  })

  it('updates interval and ease factor based on self-rating', () => {
    const now = new Date('2026-12-01T12:00:00Z')
    const first = computeNextReview(undefined, 'go-ssrf-01', 'confident', 'ok', now)
    expect(first.attempts).toBe(1)
    expect(first.intervalDays).toBe(2)
    expect(isDueForReview(first, now)).toBe(false)

    const missed = computeNextReview(first, 'go-ssrf-01', 'missed', undefined, now)
    expect(missed.attempts).toBe(2)
    expect(missed.intervalDays).toBe(0.5)
    expect(missed.notes).toBe('ok')
  })
})
