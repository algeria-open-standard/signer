import { FileCheck2, FileOutput, KeyRound, Lock, LockOpen, ScrollText, Settings as Cog, ShieldCheck, Stamp, type LucideIcon } from 'lucide-react'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'

import { Rosette, Seal, Weave } from '@/design/motifs'
import { Button, Field, Input, Notice, cx } from '@/design/ui'
import type { Key as TextKey } from '@/i18n/en'
import { api, type Inspection, type Key, type Request, type State } from '@/lib/api'
import { I18nProvider, useI18n, type Lang } from '@/lib/i18n'
import { FileSheet, KeyChoice, Whose, bestKey, canSealWith, useAct, useProblem } from '@/parts/file'
import { SealScreen, VerifyScreen } from '@/screens/files'
import { JournalScreen, KeysScreen, ProveScreen } from '@/screens/keys'
import { SettingsScreen } from '@/screens/settings'
import { ShareScreen } from '@/screens/share'

type Section = 'seal' | 'verify' | 'share' | 'keys' | 'prove' | 'journal' | 'settings'
/** What needs no key: these sections are open while the keystore is closed, and before one was ever made. */
const KEYLESS: Section[] = ['verify', 'share']
const SECTIONS: { id: Section; label: TextKey; icon: LucideIcon }[] = [
  { id: 'seal', label: 'nav.seal', icon: Stamp },
  { id: 'verify', label: 'nav.verify', icon: FileCheck2 },
  { id: 'share', label: 'nav.share', icon: FileOutput },
  { id: 'keys', label: 'nav.keys', icon: KeyRound },
  { id: 'prove', label: 'nav.prove', icon: ShieldCheck },
  { id: 'journal', label: 'nav.journal', icon: ScrollText },
  { id: 'settings', label: 'nav.settings', icon: Cog },
]

/** The door: the keystore is made on the first day, and opened with its passphrase after. */
function Door({ state, onOpen, setLang, onKeyless }: { state: State; onOpen: () => void; setLang: (lang: Lang) => void; onKeyless: () => void }) {
  const { t, lang } = useI18n()
  const problem = useProblem()
  const first = !state.exists
  const [passphrase, setPassphrase] = useState('')
  const [again, setAgain] = useState('')
  const { busy, error, run, setError } = useAct()
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (first && [...passphrase].length < state.minPassphrase) return setError('short')
    if (first && passphrase !== again) return setError('again')
    void run(() => (first ? api.create(passphrase) : api.unlock(passphrase))).then((out) => out !== undefined && onOpen())
  }
  const waiting = state.requests.length
  return (
    <div className="grid h-full grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
      <div className="relative isolate flex flex-col justify-between overflow-hidden bg-night p-10 text-paper">
        <Rosette className="pointer-events-none absolute -end-48 -bottom-48 -z-10 text-brass opacity-40" size={640} />
        <div className="flex items-center gap-3">
          <Seal size={44} tone="light" drawn />
          <span className="font-display text-2xl font-semibold">{t('app.name')}</span>
        </div>
        <div>
          <p className="rise max-w-sm font-display text-[2rem] leading-tight font-medium">{t('app.tagline')}</p>
          <ul className="mt-8 grid max-w-sm gap-0 text-paper/75">
            {(['lock.panel.1', 'lock.panel.2', 'lock.panel.3'] as const).map((key, i) => (
              <li key={key} className="rise border-t border-white/12 py-3" style={{ ['--delay' as string]: `${0.15 + i * 0.1}s` }}>
                {t(key)}
              </li>
            ))}
          </ul>
        </div>
      </div>
      <div className="relative isolate grid place-items-center overflow-hidden p-10">
        <Weave className="absolute inset-0 -z-10 rtl:-scale-x-100" opacity={0.35} fade="radial-gradient(ellipse at 80% 10%, black 5%, transparent 65%)" />
        <div className="absolute end-8 top-7 inline-flex rounded-lg p-0.5 ring-1 ring-ink/12">
          {(['en', 'ar'] as const).map((code) => (
            <button key={code} type="button" lang={code} aria-pressed={lang === code} onClick={() => setLang(code)} className={cx('rounded-md px-2.5 py-1 text-sm font-medium transition-colors', lang === code ? 'bg-ink text-paper' : 'text-ink-2 hover:text-ink')}>
              {code === 'en' ? 'EN' : 'ع'}
            </button>
          ))}
        </div>
        <form onSubmit={submit} className="rise grid w-full max-w-sm gap-5">
          <div>
            <h1 className="text-[2rem]">{t(first ? 'first.title' : 'lock.title')}</h1>
            <p className="mt-2 text-ink-2">{t(first ? 'first.lead' : 'lock.lead')}</p>
          </div>
          {!first && waiting > 0 && <Notice tone="pending">{t('lock.waiting', { count: waiting })}</Notice>}
          <Field label={t('lock.passphrase')} hint={first ? t('first.hint', { min: state.minPassphrase }) : undefined}>
            {(f) => <Input {...f} type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} autoFocus required autoComplete="off" />}
          </Field>
          {first && <Field label={t('first.again')}>{(f) => <Input {...f} type="password" value={again} onChange={(e) => setAgain(e.target.value)} required autoComplete="off" />}</Field>}
          {first && <p className="text-sm text-ink-3">{t('first.warning')}</p>}
          {error && <Notice tone="alert">{problem(error, { min: state.minPassphrase })}</Notice>}
          <Button type="submit" size="large" busy={busy}>
            {t(first ? 'first.submit' : 'lock.submit')}
          </Button>
          {/* verifying a file and preparing a copy to share use no key: they are open without the keystore */}
          <p className="border-t border-paper-3 pt-4 text-sm text-ink-3">
            {t('lock.keyless')}{' '}
            <button type="button" onClick={onKeyless} className="link font-medium text-forest">
              {t('lock.keyless.go')}
            </button>
          </p>
        </form>
      </div>
    </div>
  )
}

/** A request of other software, put before the person: who asks, whose file it is, and nothing done until they say so. */
function Approval({ request, more, keys, onSettled, onKeys }: { request: Request; more: number; keys: Key[]; onSettled: () => void; onKeys: () => void }) {
  const { t } = useI18n()
  const problem = useProblem()
  const file = request.file
  const [kid, setKid] = useState(() => (file ? bestKey(file, keys) : ''))
  const { busy, error, run } = useAct()
  const usable = keys.filter((k) => !k.replacedAt)
  const access = request.kind === 'access'
  const approve = () => void run(() => api.approve(request.id, kid)).then((out) => out && onSettled())
  const deny = () => void run(() => api.deny(request.id)).then(onSettled)
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-night/55 p-6 backdrop-blur-[2px]" role="dialog" aria-modal="true" aria-labelledby="request-title">
      <div className="rise grid max-h-full w-full max-w-2xl grid-rows-[auto_minmax(0,1fr)_auto] overflow-hidden rounded-3xl border border-paper-3 bg-paper shadow-2xl">
        <header className="border-b border-paper-3 px-7 py-5">
          <p className="text-sm text-ink-3">{t(`request.from.${request.from}`)}</p>
          <h2 id="request-title" className="mono selectable mt-0.5 truncate font-mono text-lg font-medium tracking-normal" dir="ltr">
            {request.requester}
          </h2>
        </header>
        <div className="grid gap-5 overflow-y-auto px-7 py-6">
          <div>
            <h3 className="text-2xl">{t(access ? 'request.access.title' : 'request.seal.title')}</h3>
            <p className="mt-1.5 text-ink-2">{t(access ? 'request.access.text' : 'request.seal.text')}</p>
          </div>
          {file && (
            <div className="grid items-start gap-6 sm:grid-cols-2">
              <FileSheet file={file} />
              <div className="grid gap-5">
                <Whose file={file} />
                {usable.length > 0 ? (
                  <KeyChoice file={file} keys={keys} value={kid} onChange={setKid} />
                ) : (
                  <Notice tone="pending" title={t('seal.nokey')}>
                    {t('seal.nokey.fix')}
                  </Notice>
                )}
              </div>
            </div>
          )}
          {error && <Notice tone="alert">{problem(error)}</Notice>}
        </div>
        <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-paper-3 bg-paper-2/60 px-7 py-4">
          <span className="text-sm text-ink-3">{more > 0 ? t('request.more', { count: more }) : ''}</span>
          <div className="flex gap-2">
            <Button variant="outline" onClick={deny} disabled={busy}>
              {t('request.refuse')}
            </Button>
            {access ? (
              <Button onClick={approve} busy={busy}>
                {t('request.allow')}
              </Button>
            ) : usable.length > 0 ? (
              <Button variant="danger" onClick={approve} busy={busy} disabled={!file || !canSealWith(file, kid)}>
                {t('request.seal.submit')}
              </Button>
            ) : (
              <Button onClick={onKeys}>{t('seal.nokey.go')}</Button>
            )}
          </div>
        </footer>
      </div>
    </div>
  )
}

function Window({ state, reload, keyless, onDoor }: { state: State; reload: () => void; keyless?: boolean; onDoor?: () => void }) {
  const { t } = useI18n()
  const [section, setSection] = useState<Section>(keyless ? 'verify' : 'seal')
  const [keys, setKeys] = useState<Key[]>([])
  const [toVerify, setToVerify] = useState<Inspection | null>(null)
  const [hidden, setHidden] = useState<string | null>(null)
  const reloadKeys = useCallback(() => void api.keys().then(setKeys, () => {}), [])
  useEffect(reloadKeys, [reloadKeys])

  const go = (next: Section) => {
    setToVerify(null)
    setSection(next)
  }
  // the first request that waits is shown; going to the keys to make one puts it aside for a moment
  const request = keyless ? undefined : state.requests.find((r) => r.id !== hidden)
  return (
    <div className="flex h-full">
      <aside className="relative isolate flex w-60 shrink-0 flex-col overflow-hidden bg-night text-paper">
        <Rosette className="pointer-events-none absolute -start-44 -bottom-44 -z-10 text-brass opacity-30" size={440} />
        <div className="flex items-center gap-3 px-5 pt-6 pb-7">
          <Seal size={36} tone="light" />
          <span className="font-display text-lg font-semibold">{t('app.name')}</span>
        </div>
        <nav aria-label={t('nav.label')} className="grid gap-0.5 px-3">
          {SECTIONS.filter(({ id }) => !keyless || KEYLESS.includes(id)).map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => go(id)}
              aria-current={section === id ? 'page' : undefined}
              className={cx(
                'relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-start text-[0.95rem] transition-colors before:absolute before:inset-y-2.5 before:start-0 before:w-0.5 before:rounded-full before:bg-brass-light before:transition-transform before:duration-300',
                section === id ? 'bg-white/[0.07] font-medium text-paper before:scale-y-100' : 'text-paper/65 before:scale-y-0 hover:bg-white/[0.04] hover:text-paper',
              )}
            >
              <Icon className="size-[1.1rem] shrink-0" strokeWidth={1.7} aria-hidden="true" />
              {t(label)}
            </button>
          ))}
        </nav>
        <div className="mt-auto grid gap-3 px-5 pb-5">
          {keyless ? (
            <>
              <p className="text-xs text-paper/50">{t('rail.keyless')}</p>
              <Button variant="quiet" size="small" className="justify-start bg-white/[0.06] text-paper hover:bg-white/[0.12]" onClick={onDoor}>
                <LockOpen aria-hidden="true" />
                {t(state.exists ? 'nav.unlock' : 'nav.create')}
              </Button>
            </>
          ) : (
            <>
              <p className="text-xs text-paper/50">{state.apiRunning ? t('rail.api.on', { port: state.port }) : t('rail.api.off')}</p>
              <Button variant="quiet" size="small" className="justify-start bg-white/[0.06] text-paper hover:bg-white/[0.12]" onClick={() => void api.lock().then(reload)}>
                <Lock aria-hidden="true" />
                {t('nav.lock')}
              </Button>
            </>
          )}
        </div>
      </aside>
      <main className="min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-5xl px-10 py-9" key={section}>
          {section === 'seal' && <SealScreen native={state.native} keys={keys} onKeys={() => go('keys')} onVerify={(file) => (setToVerify(file), setSection('verify'))} />}
          {section === 'verify' && <VerifyScreen native={state.native} given={toVerify} />}
          {section === 'share' && <ShareScreen native={state.native} onVerify={(file) => (setToVerify(file), setSection('verify'))} />}
          {section === 'keys' && <KeysScreen keys={keys} reload={reloadKeys} />}
          {section === 'prove' && <ProveScreen />}
          {section === 'journal' && <JournalScreen />}
          {section === 'settings' && <SettingsScreen state={state} reload={reload} reloadKeys={reloadKeys} />}
        </div>
      </main>
      {request && (
        <Approval
          key={request.id}
          request={request}
          more={state.requests.length - 1}
          keys={keys}
          onSettled={reload}
          onKeys={() => {
            setHidden(request.id)
            go('keys')
            window.setTimeout(() => setHidden(null), 90_000)
          }}
        />
      )}
    </div>
  )
}

export default function App() {
  const [state, setState] = useState<State | null>(null)
  // the two sections that need no key, opened from the door while the keystore stays closed
  const [keyless, setKeyless] = useState(false)
  const [down, setDown] = useState(false)
  const reload = useCallback(
    () =>
      void api.state().then(
        (s) => (setState(s), setDown(false)),
        () => setDown(true),
      ),
    [],
  )
  // the window asks how things stand every second: a request of other software shows at once, and the lock falls when it is due
  useEffect(() => {
    reload()
    const timer = window.setInterval(reload, 1000)
    return () => window.clearInterval(timer)
  }, [reload])
  // a hand on the window keeps the keystore open; an idle window lets it lock
  const last = useRef(0)
  useEffect(() => {
    const touch = () => {
      if (Date.now() - last.current < 20_000) return
      last.current = Date.now()
      void api.touch().catch(() => {})
    }
    window.addEventListener('pointerdown', touch)
    window.addEventListener('keydown', touch)
    return () => {
      window.removeEventListener('pointerdown', touch)
      window.removeEventListener('keydown', touch)
    }
  }, [])
  // the language asked of the door before the keystore opens is kept as the setting
  const setLang = useCallback(
    (lang: Lang) => {
      if (!state) return
      const s = state.settings
      setState({ ...state, settings: { ...s, lang } })
      void api.saveSettings({ lang, lockMinutes: s.lockMinutes, api: s.api }).then(reload, reload)
    },
    [state, reload],
  )
  if (!state) return <div className="grid h-full place-items-center">{down && <ErrorLine />}</div>
  return (
    <I18nProvider lang={state.settings.lang} setLang={setLang}>
      {state.unlocked ? (
        <Window key="open" state={state} reload={reload} />
      ) : keyless ? (
        <Window key="keyless" state={state} reload={reload} keyless onDoor={() => setKeyless(false)} />
      ) : (
        <Door state={state} onOpen={() => (setKeyless(false), reload())} setLang={setLang} onKeyless={() => setKeyless(true)} />
      )}
    </I18nProvider>
  )
}

function ErrorLine() {
  return <p className="text-ink-3">AOS Signer</p>
}
