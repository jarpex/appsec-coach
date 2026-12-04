import { beforeEach, describe, expect, it } from 'vitest'
import { STARTER_SNIPPETS } from '../data/sampleSnippets'
import { useAppStore } from './useAppStore'
import type { Snippet } from '../types/domain'

const base = STARTER_SNIPPETS[0]

function makeSnippet(overrides: Partial<Snippet>): Snippet {
  return { ...base, ...overrides }
}

function resetStore() {
  useAppStore.setState({
    progress: {},
    customSnippets: [],
    mockHistory: [],
    settings: { hideCategoryInPractice: true },
  })
}

describe('useAppStore', () => {
  beforeEach(resetStore)

  it('imports valid custom snippets and reports added vs updated', () => {
    const s = makeSnippet({ id: 'custom-1', title: 'Custom one' })
    const first = useAppStore.getState().importCustomSnippets(JSON.stringify([s]))
    expect(first.error).toBeUndefined()
    expect(first.added).toBe(1)
    expect(first.updated).toBe(0)
    expect(useAppStore.getState().customSnippets).toHaveLength(1)

    const updated = makeSnippet({ id: 'custom-1', title: 'Custom one v2' })
    const second = useAppStore
      .getState()
      .importCustomSnippets(JSON.stringify(updated))
    expect(second.added).toBe(0)
    expect(second.updated).toBe(1)
    expect(useAppStore.getState().customSnippets).toHaveLength(1)
    expect(useAppStore.getState().customSnippets[0].title).toBe('Custom one v2')
  })

  it('rejects malformed snippet JSON with an error message', () => {
    const res = useAppStore.getState().importCustomSnippets('{ not json ]')
    expect(res.error).toBeDefined()
    expect(res.added).toBe(0)
    expect(useAppStore.getState().customSnippets).toHaveLength(0)
  })

  it('rejects schema-invalid snippets (out-of-range vulnerableLines)', () => {
    const bad = makeSnippet({ id: 'bad-1', vulnerableLines: [999] })
    const res = useAppStore.getState().importCustomSnippets(JSON.stringify(bad))
    expect(res.error).toBeDefined()
    expect(useAppStore.getState().customSnippets).toHaveLength(0)
  })

  it('round-trips a backup through export and import', () => {
    const s = makeSnippet({ id: 'custom-2', title: 'Backup me' })
    useAppStore.getState().importCustomSnippets(JSON.stringify(s))
    useAppStore
      .getState()
      .recordAttempt(base.id, 'confident', 'note-1')

    const exported = useAppStore.getState().exportBackup()
    const parsed = JSON.parse(exported)
    expect(parsed.schemaVersion).toBe(1)
    expect(Object.keys(parsed.progress)).toContain(base.id)

    resetStore()
    expect(useAppStore.getState().customSnippets).toHaveLength(0)

    const res = useAppStore.getState().importBackup(exported)
    expect(res.ok).toBe(true)
    expect(useAppStore.getState().customSnippets).toHaveLength(1)
    expect(useAppStore.getState().progress[base.id]?.notes).toBe('note-1')
  })

  it('resetAllProgress clears progress and mock history but keeps custom snippets', () => {
    const s = makeSnippet({ id: 'custom-3' })
    useAppStore.getState().importCustomSnippets(JSON.stringify(s))
    useAppStore.getState().recordAttempt(base.id, 'missed')
    useAppStore.getState().addMockResult({
      id: 'mock-1',
      createdAt: new Date().toISOString(),
      presetName: 'Short Track',
      durationSeconds: 60,
      items: [],
    })

    useAppStore.getState().resetAllProgress()
    expect(useAppStore.getState().progress).toEqual({})
    expect(useAppStore.getState().mockHistory).toEqual([])
    expect(useAppStore.getState().customSnippets).toHaveLength(1)
  })

  it('saveNote creates a progress entry when none exists', () => {
    useAppStore.getState().saveNote(base.id, 'fresh note')
    const p = useAppStore.getState().progress[base.id]
    expect(p?.notes).toBe('fresh note')
    expect(p?.attempts).toBe(0)
  })
})