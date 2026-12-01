import { describe, expect, it } from 'vitest'
import { CATEGORY_MAP } from '../data/categories'
import { SAFE_EXAM_SNIPPETS, STARTER_SNIPPETS } from '../data/sampleSnippets'
import { buildExamSession, computeTargetSafeCount } from './exam'

describe('Exam stratified sampling', () => {
  const combinedPool = [...STARTER_SNIPPETS, ...SAFE_EXAM_SNIPPETS]

  it('samples Short Track with 80/20 Go/Python vs PHP/JS split and P0/P1 tiers only', () => {
    expect(computeTargetSafeCount(5, 0.2, 10)).toBe(1)
    expect(computeTargetSafeCount(10, 0.2, 10)).toBe(2)
    expect(computeTargetSafeCount(10, 0.3, 10)).toBe(3)
    expect(computeTargetSafeCount(10, 0, 10)).toBe(0)

    const shortTen = buildExamSession({
      snippets: combinedPool,
      preset: 'short-track',
      limit: 10,
      safeRatio: 0.2,
    })
    expect(shortTen).toHaveLength(10)
    expect(shortTen.filter((s) => !s.isVulnerable)).toHaveLength(2)
    for (const s of shortTen) {
      expect(['go', 'python', 'php', 'javascript']).toContain(s.language)
      expect(['P0', 'P1']).toContain(CATEGORY_MAP[s.category]?.priorityTier)
    }

    const coreCount = shortTen.filter(
      (s) => s.language === 'go' || s.language === 'python',
    ).length
    expect(coreCount).toBeGreaterThanOrEqual(7)
  })

  it('filters go-python-p0 strictly to Go and Python P0 topics', () => {
    const p0Five = buildExamSession({
      snippets: combinedPool,
      preset: 'go-python-p0',
      limit: 5,
      safeRatio: 0.2,
    })
    expect(p0Five).toHaveLength(5)
    expect(p0Five.filter((s) => !s.isVulnerable)).toHaveLength(1)
    for (const s of p0Five) {
      expect(['go', 'python']).toContain(s.language)
      expect(CATEGORY_MAP[s.category]?.priorityTier).toBe('P0')
    }
  })

  it('excludes direct paired vulnerable clone when safe counterpart is sampled', () => {
    const safeSample = SAFE_EXAM_SNIPPETS.find((s) => s.pairedWith)!
    const pairedVuln = STARTER_SNIPPETS.find((s) => s.id === safeSample.pairedWith)!
    const otherVuln = STARTER_SNIPPETS.find((s) => s.id !== pairedVuln.id)!

    const session = buildExamSession({
      snippets: [safeSample, pairedVuln, otherVuln],
      preset: 'all-mix',
      limit: 2,
      safeRatio: 0.5,
      rng: () => 0.1,
    })

    const ids = new Set(session.map((s) => s.id))
    expect(ids.has(safeSample.id)).toBe(true)
    expect(ids.has(pairedVuln.id)).toBe(false)
    expect(ids.has(otherVuln.id)).toBe(true)
  })
})
