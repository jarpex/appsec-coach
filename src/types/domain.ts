import { z } from 'zod'
import { useLocaleStore } from '../i18n/locale'

export const LANGUAGE_IDS = [
  'go',
  'php',
  'java',
  'javascript',
  'python',
  'rust',
  'csharp',
  'kotlin',
  'swift',
  'c',
  'cpp',
] as const

export const LanguageIdSchema = z.enum(LANGUAGE_IDS)
export type LanguageId = z.infer<typeof LanguageIdSchema>

export const CATEGORY_IDS = [
  'idor',
  'ssrf',
  'sqli',
  'race-condition',
  'path-traversal',
  'command-injection',
  'deserialization',
  'xss',
  'xxe',
  'ssti',
  'jwt-session',
  'open-redirect',
  'prototype-pollution',
  'redos',
  'mass-assignment',
  'integer-overflow',
  'weak-crypto',
  'bfla',
  'unsafe-ffi',
  'prompt-injection',
  'ml-security',
  'nosql-storage',
  'file-upload-media',
  'cors-secrets-reliability',
] as const

export const CategoryIdSchema = z.enum(CATEGORY_IDS)
export type CategoryId = z.infer<typeof CategoryIdSchema>

export const DifficultySchema = z.enum(['junior', 'middle', 'senior'])
export type Difficulty = z.infer<typeof DifficultySchema>

export const SnippetExplanationSchema = z.object({
  rootCause: z.string().min(1),
  exploitation: z.string().min(1),
  fixCode: z.string().min(1),
  fixNotes: z.string().min(1),
  interviewChecklist: z.array(z.string().min(1)).min(1),
})

export const SnippetSchema = z
  .object({
    id: z.string().min(1),
    title: z.string().min(1),
    language: LanguageIdSchema,
    category: CategoryIdSchema,
    difficulty: DifficultySchema,
    tags: z.array(z.string()).default([]),
    code: z.string().min(1),
    isVulnerable: z.boolean().default(true),
    vulnerableLines: z.array(z.number().int().positive()).default([]),
    pairedWith: z.string().min(1).optional(),
    hints: z.array(z.string().min(1)).default([]),
    explanation: SnippetExplanationSchema,
  })
  .superRefine((snippet, ctx) => {
    const isEn = useLocaleStore.getState().locale === 'en'
    const lineCount = snippet.code.split('\n').length
    if (snippet.isVulnerable && snippet.vulnerableLines.length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: isEn
          ? 'A vulnerable snippet must specify at least one line in vulnerableLines'
          : 'Уязвимый сниппет должен содержать хотя бы одну строку в vulnerableLines',
        path: ['vulnerableLines'],
      })
    }
    if (!snippet.isVulnerable && snippet.vulnerableLines.length > 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: isEn
          ? 'A safe snippet (isVulnerable: false) must not have vulnerableLines'
          : 'Безопасный сниппет (isVulnerable: false) не должен иметь vulnerableLines',
        path: ['vulnerableLines'],
      })
    }
    for (const line of snippet.vulnerableLines) {
      if (line > lineCount) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: isEn
            ? `Line number ${line} exceeds the code line count (${lineCount})`
            : `Номер строки ${line} превышает количество строк в коде (${lineCount})`,
          path: ['vulnerableLines'],
        })
      }
    }
  })

export type Snippet = z.infer<typeof SnippetSchema>

export const SnippetPackSchema = z.array(SnippetSchema)

export type SelfRating = 'missed' | 'with_hints' | 'confident'

export interface SnippetProgress {
  snippetId: string
  attempts: number
  lastRating: SelfRating
  lastReviewedAt: string
  nextReviewAt: string
  intervalDays: number
  easeFactor: number
  notes: string
}

export interface MockInterviewResult {
  id: string
  createdAt: string
  presetName: string
  durationSeconds: number
  items: Array<{
    snippetId: string
    selectedLines: number[]
    selectedCategory: CategoryId | 'safe' | null
    lineMatchScore: number // 0..1
    categoryCorrect: boolean
    timeSpentSeconds: number
  }>
}
