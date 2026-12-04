import { describe, expect, it } from 'vitest'
import { SnippetSchema } from '../types/domain'
import { CATEGORIES } from './categories'
import { SAFE_EXAM_SNIPPETS, STARTER_SNIPPETS } from './sampleSnippets'

describe('Categories and starter snippets', () => {
  it('defines all 24 AppSec categories', () => {
    expect(CATEGORIES).toHaveLength(24)
    const ids = new Set(CATEGORIES.map((c) => c.id))
    expect(ids.size).toBe(24)
  })

  it('validates starter snippets and rejects out-of-bounds line numbers', () => {
    expect(STARTER_SNIPPETS.length).toBe(349)
    expect(STARTER_SNIPPETS.every((s) => s.isVulnerable)).toBe(true)
    const uniqueIds = new Set(STARTER_SNIPPETS.map((s) => s.id))
    expect(uniqueIds.size).toBe(STARTER_SNIPPETS.length)

    for (const coreCat of [
      'idor',
      'ssrf',
      'sqli',
      'race-condition',
      'path-traversal',
      'command-injection',
    ] as const) {
      const hasPython = STARTER_SNIPPETS.some(
        (s) => s.category === coreCat && s.language === 'python',
      )
      expect(hasPython).toBe(true)
    }

    const invalid = {
      ...STARTER_SNIPPETS[0],
      vulnerableLines: [999],
    }
    const result = SnippetSchema.safeParse(invalid)
    expect(result.success).toBe(false)
  })

  it('validates safe exam counterpart snippets and paired IDs', () => {
    expect(SAFE_EXAM_SNIPPETS.length).toBe(30)
    const starterIds = new Set(STARTER_SNIPPETS.map((s) => s.id))
    const safeIds = new Set(SAFE_EXAM_SNIPPETS.map((s) => s.id))
    expect(safeIds.size).toBe(SAFE_EXAM_SNIPPETS.length)

    for (const s of SAFE_EXAM_SNIPPETS) {
      expect(s.isVulnerable).toBe(false)
      expect(s.vulnerableLines).toEqual([])
      expect(starterIds.has(s.id)).toBe(false)
      expect(['go', 'python']).toContain(s.language)
      if (s.pairedWith) {
        expect(starterIds.has(s.pairedWith)).toBe(true)
      }
    }
  })

  it('ensures vulnerableLines never point to empty, comment-only, or brace-only lines', () => {
    const violations: string[] = []
    for (const s of STARTER_SNIPPETS) {
      const lines = s.code.split('\n')
      for (const ln of s.vulnerableLines) {
        const trimmed = (lines[ln - 1] ?? '').trim()
        if (
          trimmed === '' ||
          /^(\/\/|\/\*|\*($|\s)|--(?:\s|$)|<!--|#(?:\s|$))/.test(trimmed) ||
          /^[{}()[\];,]+$/.test(trimmed)
        ) {
          violations.push(`${s.id}:L${ln}="${trimmed}"`)
        }
      }
    }
    expect(violations).toEqual([])
  })
})
