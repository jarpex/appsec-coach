import { z } from 'zod'
import { create } from 'zustand'
import { createJSONStorage, persist } from 'zustand/middleware'
import { useLocaleStore } from '../i18n/locale'
import { computeNextReview } from '../lib/srs'
import {
  CategoryIdSchema,
  SnippetPackSchema,
  SnippetSchema,
  type MockInterviewResult,
  type SelfRating,
  type Snippet,
  type SnippetProgress,
} from '../types/domain'

const ProgressItemSchema = z.object({
  snippetId: z.string(),
  attempts: z.number().int().nonnegative(),
  lastRating: z.enum(['missed', 'with_hints', 'confident']),
  lastReviewedAt: z.string(),
  nextReviewAt: z.string(),
  intervalDays: z.number().nonnegative(),
  easeFactor: z.number().positive(),
  notes: z.string(),
})

const MockResultSchema = z.object({
  id: z.string(),
  createdAt: z.string(),
  presetName: z.string(),
  durationSeconds: z.number().nonnegative(),
  items: z.array(
    z.object({
      snippetId: z.string(),
      selectedLines: z.array(z.number()),
      selectedCategory: z.union([CategoryIdSchema, z.literal('safe')]).nullable(),
      lineMatchScore: z.number(),
      categoryCorrect: z.boolean(),
      timeSpentSeconds: z.number(),
    }),
  ),
})

export const BackupSchema = z.object({
  schemaVersion: z.number().int().positive(),
  exportedAt: z.string(),
  progress: z.record(z.string(), ProgressItemSchema),
  customSnippets: z.array(SnippetSchema).default([]),
  mockHistory: z.array(MockResultSchema).default([]),
})

export interface AppSettings {
  hideCategoryInPractice: boolean
}

interface AppState {
  progress: Record<string, SnippetProgress>
  customSnippets: Snippet[]
  mockHistory: MockInterviewResult[]
  settings: AppSettings

  recordAttempt: (snippetId: string, rating: SelfRating, notes?: string) => void
  saveNote: (snippetId: string, notes: string) => void
  updateSettings: (partial: Partial<AppSettings>) => void
  importCustomSnippets: (rawJson: string) => { added: number; updated: number; error?: string }
  removeCustomSnippet: (snippetId: string) => void
  addMockResult: (result: MockInterviewResult) => void
  exportBackup: () => string
  importBackup: (rawJson: string) => { ok: boolean; error?: string }
  resetAllProgress: () => void
}

const DEFAULT_SETTINGS: AppSettings = {
  hideCategoryInPractice: true,
}

export const useAppStore = create<AppState>()(
  persist(
    (set, get) => ({
      progress: {},
      customSnippets: [],
      mockHistory: [],
      settings: DEFAULT_SETTINGS,

      recordAttempt: (snippetId, rating, notes) => {
        set((state) => {
          const updated = computeNextReview(
            state.progress[snippetId],
            snippetId,
            rating,
            notes,
          )
          return {
            progress: {
              ...state.progress,
              [snippetId]: updated,
            },
          }
        })
      },

      saveNote: (snippetId, notes) => {
        set((state) => {
          const existing = state.progress[snippetId]
          if (existing) {
            return {
              progress: {
                ...state.progress,
                [snippetId]: { ...existing, notes },
              },
            }
          }
          const now = new Date().toISOString()
          return {
            progress: {
              ...state.progress,
              [snippetId]: {
                snippetId,
                attempts: 0,
                lastRating: 'with_hints',
                lastReviewedAt: now,
                nextReviewAt: now,
                intervalDays: 0,
                easeFactor: 2.5,
                notes,
              },
            },
          }
        })
      },

      updateSettings: (partial) => {
        set((state) => ({
          settings: { ...state.settings, ...partial },
        }))
      },

      importCustomSnippets: (rawJson) => {
        try {
          const parsedJson = JSON.parse(rawJson)
          const arr = Array.isArray(parsedJson) ? parsedJson : [parsedJson]
          const validated = SnippetPackSchema.parse(arr)

          let added = 0
          let updated = 0
          const existingMap = new Map(
            get().customSnippets.map((s) => [s.id, s] as const),
          )
          for (const snippet of validated) {
            if (existingMap.has(snippet.id)) {
              updated += 1
            } else {
              added += 1
            }
            existingMap.set(snippet.id, snippet)
          }

          set({ customSnippets: Array.from(existingMap.values()) })
          return { added, updated }
        } catch (err) {
          const fallback =
            useLocaleStore.getState().locale === 'en'
              ? 'Invalid snippets JSON'
              : 'Некорректный JSON сниппетов'
          const message = err instanceof Error ? err.message : fallback
          return { added: 0, updated: 0, error: message }
        }
      },

      removeCustomSnippet: (snippetId) => {
        set((state) => ({
          customSnippets: state.customSnippets.filter((s) => s.id !== snippetId),
        }))
      },

      addMockResult: (result) => {
        set((state) => ({
          mockHistory: [result, ...state.mockHistory].slice(0, 50),
        }))
      },

      exportBackup: () => {
        const state = get()
        return JSON.stringify(
          {
            schemaVersion: 1,
            exportedAt: new Date().toISOString(),
            progress: state.progress,
            customSnippets: state.customSnippets,
            mockHistory: state.mockHistory,
          },
          null,
          2,
        )
      },

      importBackup: (rawJson) => {
        try {
          const parsed = BackupSchema.parse(JSON.parse(rawJson))
          set({
            progress: parsed.progress,
            customSnippets: parsed.customSnippets,
            mockHistory: parsed.mockHistory,
          })
          return { ok: true }
        } catch (err) {
          const fallback =
            useLocaleStore.getState().locale === 'en'
              ? 'Failed to parse backup'
              : 'Не удалось прочитать бэкап'
          return {
            ok: false,
            error: err instanceof Error ? err.message : fallback,
          }
        }
      },

      resetAllProgress: () => {
        set({
          progress: {},
          mockHistory: [],
        })
      },
    }),
    {
      name: 'appsec-coach-storage',
      version: 1,
      storage: createJSONStorage(() => localStorage),
      partialize: (state) => ({
        progress: state.progress,
        customSnippets: state.customSnippets,
        mockHistory: state.mockHistory,
        settings: state.settings,
      }),
    },
  ),
)
