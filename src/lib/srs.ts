import type { SelfRating, SnippetProgress } from '../types/domain'

const DAY_MS = 24 * 60 * 60 * 1000

export function computeNextReview(
  prev: SnippetProgress | undefined,
  snippetId: string,
  rating: SelfRating,
  notes?: string,
  now: Date = new Date(),
): SnippetProgress {
  const prevInterval = prev?.intervalDays ?? 0
  const prevEase = prev?.easeFactor ?? 2.5

  let nextInterval = 1
  let nextEase = prevEase

  if (rating === 'missed') {
    nextInterval = 0.5 // повторить через 12 часов
    nextEase = Math.max(1.3, prevEase - 0.25)
  } else if (rating === 'with_hints') {
    nextInterval = prevInterval < 1 ? 1 : Math.round(prevInterval * 1.4)
    nextEase = Math.max(1.3, prevEase - 0.1)
  } else {
    // confident
    if (prevInterval < 1) {
      nextInterval = 2
    } else if (prevInterval === 1) {
      nextInterval = 4
    } else {
      nextInterval = Math.round(prevInterval * prevEase)
    }
    nextEase = Math.min(3.0, prevEase + 0.1)
  }

  const nextReviewDate = new Date(now.getTime() + nextInterval * DAY_MS)

  return {
    snippetId,
    attempts: (prev?.attempts ?? 0) + 1,
    lastRating: rating,
    lastReviewedAt: now.toISOString(),
    nextReviewAt: nextReviewDate.toISOString(),
    intervalDays: nextInterval,
    easeFactor: Number(nextEase.toFixed(2)),
    notes: notes !== undefined ? notes : (prev?.notes ?? ''),
  }
}

export function isDueForReview(
  progress: SnippetProgress | undefined,
  now: Date = new Date(),
): boolean {
  if (!progress) return true
  return new Date(progress.nextReviewAt).getTime() <= now.getTime()
}

export function computeLineMatchScore(
  selectedLines: number[],
  targetLines: number[],
  isVulnerable: boolean,
): number {
  if (!isVulnerable) {
    return selectedLines.length === 0 ? 1 : 0
  }
  if (targetLines.length === 0) return 0
  if (selectedLines.length === 0) return 0

  const selectedSet = new Set(selectedLines)
  const targetSet = new Set(targetLines)

  let intersection = 0
  for (const line of selectedSet) {
    if (targetSet.has(line)) intersection += 1
  }

  const union = new Set([...selectedSet, ...targetSet]).size
  return union === 0 ? 0 : Number((intersection / union).toFixed(2))
}
