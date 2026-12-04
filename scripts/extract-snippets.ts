import { STARTER_SNIPPETS, SAFE_EXAM_SNIPPETS } from '../src/data/sampleSnippets'
import { CATEGORIES } from '../src/data/categories'
import fs from 'node:fs'

const all = [...STARTER_SNIPPETS, ...SAFE_EXAM_SNIPPETS]
const outDir = 'C:/Users/Asya/AppData/Local/hermes/cache/scratch/snippets'
fs.mkdirSync(outDir, { recursive: true })

// group by category
const byCat = new Map<string, typeof all>()
for (const s of all) {
  if (!byCat.has(s.category)) byCat.set(s.category, [])
  byCat.get(s.category)!.push(s)
}

// write one JSON per category with only translatable fields
for (const [cat, items] of byCat) {
  const slim = items.map((s) => ({
    id: s.id,
    title: s.title,
    hints: s.hints,
    explanation: {
      rootCause: s.explanation.rootCause,
      exploitation: s.explanation.exploitation,
      fixNotes: s.explanation.fixNotes,
      interviewChecklist: s.explanation.interviewChecklist,
    },
  }))
  fs.writeFileSync(`${outDir}/${cat}.json`, JSON.stringify(slim, null, 2), 'utf8')
}

// summary
console.log('categories:', byCat.size)
console.log('total snippets:', all.length)
for (const [cat, items] of [...byCat.entries()].sort()) {
  console.log(`  ${cat}: ${items.length}`)
}
// also dump category meta ids for reference
fs.writeFileSync(`${outDir}/_categories.json`, JSON.stringify(CATEGORIES.map(c => ({id:c.id, name:c.name})), null, 2))