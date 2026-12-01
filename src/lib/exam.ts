import { CATEGORY_MAP } from '../data/categories'
import type { Snippet } from '../types/domain'

export type ExamPreset = 'short-track' | 'go-python-p0' | 'all-mix'

const CORE_LANGS = new Set(['go', 'python'])
const SECOND_TIER_LANGS = new Set(['php', 'javascript'])

export interface BuildExamSessionOptions {
  snippets: Snippet[]
  preset: ExamPreset
  limit: number
  safeRatio: number
  rng?: () => number
}

export function shuffleFisherYates<T>(
  items: readonly T[],
  rng: () => number = Math.random,
): T[] {
  const copy = [...items]
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1))
    ;[copy[i], copy[j]] = [copy[j], copy[i]]
  }
  return copy
}

export function filterExamPool(snippets: readonly Snippet[], preset: ExamPreset): Snippet[] {
  if (preset === 'short-track') {
    const filtered = snippets.filter((s) => {
      const langOk = CORE_LANGS.has(s.language) || SECOND_TIER_LANGS.has(s.language)
      const tier = CATEGORY_MAP[s.category]?.priorityTier
      return langOk && (tier === 'P0' || tier === 'P1')
    })
    return filtered.length > 0 ? filtered : [...snippets]
  }
  if (preset === 'go-python-p0') {
    const filtered = snippets.filter((s) => {
      const tier = CATEGORY_MAP[s.category]?.priorityTier
      return CORE_LANGS.has(s.language) && tier === 'P0'
    })
    return filtered.length > 0 ? filtered : [...snippets]
  }
  return [...snippets]
}

export function computeTargetSafeCount(
  limit: number,
  safeRatio: number,
  availableSafe: number,
  rng: () => number = Math.random,
): number {
  if (limit <= 0 || safeRatio <= 0 || availableSafe <= 0) return 0
  const exact = limit * safeRatio
  const desired = exact >= 1 ? Math.round(exact) : rng() < exact ? 1 : 0
  return Math.min(desired, availableSafe, limit)
}

function pickPrioritizedVulnerable(
  candidates: readonly Snippet[],
  count: number,
  preset: ExamPreset,
  rng: () => number,
): Snippet[] {
  if (count <= 0 || candidates.length === 0) return []
  if (preset !== 'short-track') {
    return shuffleFisherYates(candidates, rng).slice(0, count)
  }

  // Short Track: 80% Go/Python (P0 prioritised), 20% PHP/JS
  const coreP0 = shuffleFisherYates(
    candidates.filter(
      (s) => CORE_LANGS.has(s.language) && CATEGORY_MAP[s.category]?.priorityTier === 'P0',
    ),
    rng,
  )
  const coreP1 = shuffleFisherYates(
    candidates.filter(
      (s) => CORE_LANGS.has(s.language) && CATEGORY_MAP[s.category]?.priorityTier !== 'P0',
    ),
    rng,
  )
  const secondTier = shuffleFisherYates(
    candidates.filter((s) => SECOND_TIER_LANGS.has(s.language)),
    rng,
  )

  const targetSecond = Math.min(
    secondTier.length,
    count >= 5 ? Math.round(count * 0.2) : rng() < count * 0.2 ? 1 : 0,
  )
  const targetCore = count - targetSecond

  // Within core, prioritize P0 (~75%+) before P1
  const coreOrdered = [
    ...coreP0.slice(0, Math.ceil(targetCore * 0.75)),
    ...coreP1,
    ...coreP0.slice(Math.ceil(targetCore * 0.75)),
  ]
  const pickedCore = coreOrdered.slice(0, targetCore)
  const pickedSecond = secondTier.slice(0, targetSecond)

  const picked = [...pickedCore, ...pickedSecond]
  if (picked.length < count) {
    const used = new Set(picked.map((s) => s.id))
    const rest = shuffleFisherYates(candidates, rng).filter((s) => !used.has(s.id))
    picked.push(...rest.slice(0, count - picked.length))
  }
  return picked.slice(0, count)
}

export function buildExamSession({
  snippets,
  preset,
  limit,
  safeRatio,
  rng = Math.random,
}: BuildExamSessionOptions): Snippet[] {
  const pool = filterExamPool(snippets, preset)
  if (pool.length === 0 || limit <= 0) return []

  const effectiveLimit = Math.min(limit, pool.length)
  const vulnerablePool = pool.filter((s) => s.isVulnerable)
  const safePool = pool.filter((s) => !s.isVulnerable)

  const targetSafe = computeTargetSafeCount(
    effectiveLimit,
    safeRatio,
    safePool.length,
    rng,
  )

  const selectedSafe = shuffleFisherYates(safePool, rng).slice(0, targetSafe)

  const excludedPairedIds = new Set<string>()
  for (const s of selectedSafe) {
    excludedPairedIds.add(s.id)
    if (s.pairedWith) excludedPairedIds.add(s.pairedWith)
  }

  const primaryVuln = vulnerablePool.filter(
    (s) =>
      !excludedPairedIds.has(s.id) &&
      (!s.pairedWith || !excludedPairedIds.has(s.pairedWith)),
  )
  const fallbackVuln = vulnerablePool.filter((s) => !primaryVuln.includes(s))

  const neededVuln = Math.max(0, effectiveLimit - selectedSafe.length)
  let selectedVuln = pickPrioritizedVulnerable(primaryVuln, neededVuln, preset, rng)
  if (selectedVuln.length < neededVuln) {
    const used = new Set(selectedVuln.map((s) => s.id))
    const extra = shuffleFisherYates(fallbackVuln, rng).filter((s) => !used.has(s.id))
    selectedVuln = [...selectedVuln, ...extra.slice(0, neededVuln - selectedVuln.length)]
  }

  let combined = [...selectedSafe, ...selectedVuln]
  if (combined.length < effectiveLimit) {
    const usedIds = new Set(combined.map((s) => s.id))
    const remainingSafe = shuffleFisherYates(safePool, rng).filter((s) => !usedIds.has(s.id))
    combined = [...combined, ...remainingSafe.slice(0, effectiveLimit - combined.length)]
  }

  return shuffleFisherYates(combined, rng)
}
