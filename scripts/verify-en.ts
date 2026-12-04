import { STARTER_SNIPPETS, SAFE_EXAM_SNIPPETS } from '../src/data/sampleSnippets'
import * as fs from 'node:fs'
import * as path from 'node:path'

const all = [...STARTER_SNIPPETS, ...SAFE_EXAM_SNIPPETS]
const byCat = new Map<string, string[]>()
for (const s of all) {
  if (!byCat.has(s.category)) byCat.set(s.category, [])
  byCat.get(s.category)!.push(s.id)
}

const fileFor: Record<string,string> = {
  idor:'idor', ssrf:'ssrf', sqli:'sqli', 'race-condition':'race',
  'path-traversal':'pathTraversal', 'command-injection':'commandInjection',
  deserialization:'deserialization', xss:'xss', xxe:'xxe', ssti:'ssti',
  'jwt-session':'jwtSession', 'open-redirect':'openRedirect',
  'prototype-pollution':'prototypePollution', redos:'redos',
  'mass-assignment':'massAssignment', 'integer-overflow':'integerOverflow',
  'weak-crypto':'weakCrypto', bfla:'bfla', 'unsafe-ffi':'unsafeFfi',
  'prompt-injection':'promptInjection', 'ml-security':'mlSecurity',
  'nosql-storage':'nosqlStorage', 'file-upload-media':'fileUploadMedia',
  'cors-secrets-reliability':'corsSecretsReliability',
}

const enDir = 'src/i18n/en'
let problems = 0
for (const [cat, ids] of byCat) {
  const file = path.join(enDir, fileFor[cat] + '.ts')
  if (!fs.existsSync(file)) { console.log(`MISSING FILE ${cat}`); problems++; continue }
  const txt = fs.readFileSync(file, 'utf8')
  // extract keys: lines like  'id': {
  const keys = [...txt.matchAll(/^\s*['"]([^'"]+)['"]\s*:\s*\{/gm)].map(m => m[1])
  const srcSet = new Set(ids)
  const keySet = new Set(keys)
  const missing = ids.filter(i => !keySet.has(i))
  const extra = keys.filter(k => !srcSet.has(k))
  const dupes = keys.length !== keySet.size
  if (missing.length || extra.length || dupes) {
    problems++
    console.log(`${cat}: keys=${keys.length} src=${ids.length} missing=${missing.length} extra=${extra.length} dupes=${dupes}`)
    if (missing.length) console.log('   missing:', missing.slice(0,5))
    if (extra.length) console.log('   extra:', extra.slice(0,5))
  } else {
    console.log(`${cat}: OK (${keys.length})`)
  }
}
console.log('problems:', problems)