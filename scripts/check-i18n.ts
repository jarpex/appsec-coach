import { ru } from '../src/i18n/ru'
import { en } from '../src/i18n/en'

function flatten(obj, prefix = '') {
  const out = {}
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object') Object.assign(out, flatten(v, key))
    else out[key] = v
  }
  return out
}

const ruFlat = flatten(ru)
const enFlat = flatten(en)
const ruKeys = Object.keys(ruFlat).sort()
const enKeys = Object.keys(enFlat).sort()

const missingInEn = ruKeys.filter((k) => !(k in enFlat))
const missingInRu = enKeys.filter((k) => !(k in ruFlat))

console.log('ru keys:', ruKeys.length, '| en keys:', enKeys.length)
console.log('missing in EN:', missingInEn)
console.log('missing in RU:', missingInRu)
// also flag any EN value that still contains Cyrillic (untranslated leftovers)
const cyr = /[А-Яа-яЁё]/
const untranslated = enKeys.filter((k) => cyr.test(String(enFlat[k])))
console.log('EN values with Cyrillic:', untranslated)