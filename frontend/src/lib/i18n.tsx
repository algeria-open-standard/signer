import { createContext, useContext, useEffect, useMemo, type ReactNode } from 'react'

import { ar } from '@/i18n/ar'
import { en, type Key } from '@/i18n/en'

// Two languages, English and Arabic. The window takes its direction from the
// language; what a machine reads (a key, a digest) keeps its own.

export type Lang = 'en' | 'ar'
const tables: Record<Lang, Record<Key, string>> = { en, ar }

interface I18n {
  lang: Lang
  setLang: (lang: Lang) => void
  t: (key: Key, vars?: Record<string, string | number>) => string
  /** The text of a key that may not exist (a code given by the application); undefined when there is none. */
  maybe: (key: string, vars?: Record<string, string | number>) => string | undefined
  date: (iso: string | undefined) => string
  moment: (iso: string | undefined) => string
}

const Ctx = createContext<I18n | null>(null)

export function I18nProvider({ lang, setLang, children }: { lang: Lang; setLang: (lang: Lang) => void; children: ReactNode }) {
  useEffect(() => {
    document.documentElement.lang = lang
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr'
  }, [lang])
  const value = useMemo<I18n>(() => {
    const fill = (text: string, vars?: Record<string, string | number>) => {
      if (vars) for (const [name, v] of Object.entries(vars)) text = text.replaceAll(`{${name}}`, String(v))
      return text
    }
    const locale = lang === 'ar' ? 'ar-DZ' : 'en-GB'
    const day = new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'long', year: 'numeric' })
    const minute = new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
    return {
      lang,
      setLang,
      t: (key, vars) => fill(tables[lang][key] ?? en[key] ?? key, vars),
      maybe: (key, vars) => (key in en ? fill(tables[lang][key as Key] ?? en[key as Key], vars) : undefined),
      date: (iso) => (iso ? day.format(new Date(iso)) : ''),
      moment: (iso) => (iso ? minute.format(new Date(iso)) : ''),
    }
  }, [lang, setLang])
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useI18n(): I18n {
  const value = useContext(Ctx)
  if (!value) throw new Error('useI18n outside of I18nProvider')
  return value
}
