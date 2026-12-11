// The page's sixteen languages, held to the English master (web/i18n/en.json):
//
//   node web/i18n/check.mjs
//
// Every language has the master's keys, no other; a counted text (a key of `dyn` ending in _one or
// _other) has, in each language, the plural forms that language uses (Intl.PluralRules) and keeps the
// master's placeholders; every other text keeps its placeholders too; the names that are never
// translated stay as they are; and no text holds an em dash, an emoji, or a word the kit keeps out of
// its pages (quantum and its translations, and promises of safety); French keeps its spaces that
// cannot break beside ? ! ; : « ». Exit 1 with the list of faults.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = dirname(fileURLToPath(import.meta.url));
export const LANGUAGES = ['en', 'fr', 'es', 'pt', 'de', 'it', 'ru', 'tr', 'id', 'vi', 'ja', 'ko', 'zh', 'ar', 'he', 'hi'];
export const RTL = new Set(['ar', 'he']);
const KEEP = ['BIP 362', 'Taproot', 'WebAssembly', 'BTC Migration Kit'];
const BANNED = [
  /\u2014/u,
  /\p{Extended_Pictographic}/u,
  // quantum, in the forms the sixteen languages write it
  /quantum|quantique|cuántic|quântic|quantistic|Quanten|kuantum|kwant|квантов|量子|양자|קוונט|كمومي|كوانتي|lượng tử|क्वांटम/iu,
  // promises of safety, as whole words in the Latin scripts, as written elsewhere
  /(?<!\p{L})(safe|secure|guaranteed|unbreakable|protected|sécurisée?s?|protégée?s?|garantie?s?|inviolable|segur[oa]s?|garantizad[oa]s?|protegid[oa]s?|sicher|geschützt|garantiert|sicur[oa]|protett[oaie]|güvenli|garantili|aman|terjamin|an toàn|bảo đảm)(?!\p{L})/iu,
  /защищ|гарантир|безопасн|安全|保証|保證|保证|안전|보장|מאובטח|מוגן|מובטח|آمن|محمي|مضمون|सुरक्षित|गारंटी/u,
];

export function load(lang) {
  return JSON.parse(readFileSync(join(DIR, `${lang}.json`), 'utf8'));
}

/** Every text of a dictionary, as [dotted key, text]. */
export function texts(dict, prefix = '') {
  return Object.entries(dict).flatMap(([k, v]) => (typeof v === 'string' ? [[prefix + k, v]] : texts(v, `${prefix}${k}.`)));
}

const placeholders = (s) => [...s.matchAll(/\{[a-z]+\}/g)].map((m) => m[0]).sort().join(' ');
const counted = (key) => /^dyn\.[a-z_]+_(zero|one|two|few|many|other)$/.test(key);
const base = (key) => key.replace(/_(zero|one|two|few|many|other)$/, '');

/** Whether a plural form covers exactly one whole number in a language (checked up to 1000). */
export function single(lang, form) {
  const rules = new Intl.PluralRules(lang);
  let count = 0;
  for (let n = 0; n <= 1000 && count < 2; n++) if (rules.select(n) === form) count++;
  return count === 1;
}

/** The plural categories a language uses, as Intl.PluralRules reports them. */
export function pluralForms(lang) {
  return new Intl.PluralRules(lang).resolvedOptions().pluralCategories;
}

export function check(lang) {
  const faults = [];
  const master = new Map(texts(load('en')));
  const own = new Map(texts(load(lang)));
  const masterPlain = [...master.keys()].filter((k) => !counted(k));
  const ownPlain = [...own.keys()].filter((k) => !counted(k));
  for (const k of masterPlain) if (!own.has(k)) faults.push(`${lang}: ${k} is missing`);
  for (const k of ownPlain) if (!master.has(k)) faults.push(`${lang}: ${k} is not in the master`);
  const countedBases = new Set([...master.keys()].filter(counted).map(base));
  for (const b of countedBases) {
    const want = placeholders(master.get(`${b}_other`));
    for (const form of pluralForms(lang)) {
      const k = `${b}_${form}`;
      if (!own.has(k)) faults.push(`${lang}: ${k} is missing (${lang} uses the form ${form})`);
    }
    for (const [k, v] of own) {
      if (base(k) !== b || !counted(k)) continue;
      const form = k.slice(b.length + 1);
      if (!pluralForms(lang).includes(form) && form !== 'other') faults.push(`${lang}: ${k}: ${lang} has no form ${form}`);
      // A form that names one number only in this language (Arabic's one and two) may write the
      // number as a word and leave {n} out; any other placeholder stays.
      const got = placeholders(v);
      const wordForm = single(lang, form) && got === placeholders(want.replace('{n}', ''));
      if (got !== want && !wordForm) faults.push(`${lang}: ${k} changes the placeholders`);
    }
  }
  for (const [k, v] of own) {
    if (!counted(k) && master.has(k) && placeholders(v) !== placeholders(master.get(k))) faults.push(`${lang}: ${k} changes the placeholders`);
    for (const name of KEEP) if (master.has(k) && master.get(k).includes(name) && !v.includes(name)) faults.push(`${lang}: ${k} drops "${name}"`);
    for (const word of BANNED) if (word.test(v)) faults.push(`${lang}: ${k} holds ${word}`);
    if (v.trim() === '') faults.push(`${lang}: ${k} is empty`);
    // French sets a space that cannot break before ? ! ; : and inside « », so that a sign never
    // starts a line (U+202F or U+00A0).
    if (lang === 'fr' && /[ ][?!;:»]|«[ ]/.test(v)) faults.push(`${lang}: ${k} has a breakable space beside a sign`);
  }
  return faults;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const faults = LANGUAGES.flatMap((l) => {
    try {
      return check(l);
    } catch (e) {
      return [`${l}: ${e.message}`];
    }
  });
  for (const f of faults) console.error(f);
  console.log(`i18n: ${LANGUAGES.length} languages, ${faults.length} fault(s)`);
  process.exit(faults.length ? 1 : 0);
}
