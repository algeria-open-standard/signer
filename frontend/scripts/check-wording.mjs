// Holds the texts of the window to the wording of the project's site.
//
//   pnpm check:wording
//
// The window says what the application does. It does not speak of public
// bodies, of the law, or of where the project stands with regard to them, and
// it claims no standing of that kind. The word families are those of the
// site (aos-directory/web/scripts/check-wording.mjs): this fails if one of
// them is in a text of src/i18n or in index.html.
//
// A key listed in ALLOWED uses one of the words for a plain fact of the
// application.
import { readFileSync } from 'node:fs'
import path from 'node:path'

const root = path.resolve(import.meta.dirname, '..')

const FAMILIES = {
  en: [
    /\bpublic bod(y|ies)\b/i,
    /\bpublic (administration|platform|institution)s?\b/i,
    /\bauthorit(y|ies)\b/i,
    /\bauthoris(ed|ation)\b/i,
    /\baccredit/i,
    /\bofficial/i,
    /\blegal(ly)?\b/i,
    /\blaws?\b/i,
    /\bdecrees?\b/i,
    /\bregulat/i,
    /\binstitution(s|al)?\b/i,
    /\bjurist/i,
    /\bsovereign/i,
    /\bnational\b/i,
    /\bgovernment/i,
    /\bministr/i,
    /\bthe State\b/,
    /\bcompetent\b/i,
    /\bcomplian/i,
    /\baudit/i,
    /\btrust services?\b/i,
    /\b26\D{0,3}02\b/,
    /\baffiliated\b/i,
  ],
  ar: [/هيئ(ة|ات) عمومي/, /سلط(ة|ات)/, /رسمي/, /قانون/, /مرسوم|مراسيم/, /وطني/, /حكوم/, /الدولة/, /سياد/, /وزار/, /خدمات الثقة/, /مختص/, /مؤسسات الدولة/, /26\D{0,3}02/],
}
const ALLOWED = new Set([])

const texts = (name) =>
  readFileSync(path.join(root, 'src', 'i18n', name), 'utf8')
    .split('\n')
    .map((line) => /^  '([^']+)': '(.*)',\s*$/.exec(line))
    .filter(Boolean)
    .map(([, key, text]) => ({ key, text: text.replaceAll("\'", "'") }))

const wrong = []
for (const lang of ['en', 'ar']) {
  for (const { key, text } of texts(`${lang}.ts`)) {
    if (ALLOWED.has(key)) continue
    for (const family of FAMILIES[lang]) if (family.test(text)) wrong.push(`${lang}.ts  ${key}: ${family} in "${text}"`)
  }
}
const page = readFileSync(path.join(root, 'index.html'), 'utf8')
for (const family of FAMILIES.en) if (family.test(page)) wrong.push(`index.html: ${family}`)

if (wrong.length) {
  console.error(wrong.join('\n'))
  console.error(`\n${wrong.length} text(s) to reword`)
  process.exit(1)
}
console.log(`the texts of en.ts, ar.ts and index.html hold to the wording of the site (${FAMILIES.en.length} English and ${FAMILIES.ar.length} Arabic word families)`)
