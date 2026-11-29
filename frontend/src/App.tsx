import { FileCheck2, KeyRound, Lock, LockOpen, ScrollText, Settings as Cog, ShieldCheck, Stamp, type LucideIcon } from 'lucide-react'
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type DragEvent, type FormEvent } from 'react'

import { Rosette, Seal } from '@/design/motifs'
import { Button, Dialog, Field, Input, Notice, cx } from '@/design/ui'
import type { Key as TextKey } from '@/i18n/en'
import { api, type Inspection, type Key, type Request, type State } from '@/lib/api'
import { I18nProvider, useI18n, type Lang } from '@/lib/i18n'
import { FileSheet, KeyChoice, KeysGate, Whose, bestKey, canSealWith, useAct, useProblem } from '@/parts/file'
import { OpenScreen, SealScreen } from '@/screens/files'
import { JournalScreen, KeysScreen, ProveScreen } from '@/screens/keys'
import { SettingsScreen } from '@/screens/settings'
import { ShareScreen, newDraft, type CopyDraft } from '@/screens/share'

/*
 * The window opens on reading: a file is opened, verified, read, and a copy of
 * it prepared, with no key and no passphrase. Sealing is the part that asks
 * for the keystore: its sections are in the rail from the first day, and each
 * asks for the passphrase when it is entered, then lets the person through to
 * where they were going.
 */

type Section = 'open' | 'seal' | 'keys' | 'prove' | 'journal' | 'settings'
const RAIL: { id: Section; label: TextKey; icon: LucideIcon }[] = [
  { id: 'open', label: 'nav.open', icon: FileCheck2 },
  { id: 'seal', label: 'nav.seal', icon: Stamp },
  { id: 'keys', label: 'nav.keys', icon: KeyRound },
  { id: 'prove', label: 'nav.prove', icon: ShieldCheck },
  { id: 'journal', label: 'nav.journal', icon: ScrollText },
  { id: 'settings', label: 'nav.settings', icon: Cog },
]

/**
 * Whether a section waits for the keystore. Sealing, the keys and what was done
 * with them do. The settings do not: locked, they show what a reader may see
 * (the language, the directory as it is set) and ask for the passphrase at the
 * moment something the keystore protects is to be changed.
 */
function waits(section: Section, state: State): boolean {
  if (state.unlocked) return false
  return section === 'seal' || section === 'keys' || section === 'prove' || section === 'journal'
}

/** The keystore, asked for where it is needed: made on the day sealing is set up, opened with its passphrase after. */
function Gate({ state, onOpen, waiting, onLater }: { state: State; onOpen: () => void; waiting?: number; onLater?: () => void }) {
  const { t } = useI18n()
  const problem = useProblem()
  const first = !state.exists
  const [passphrase, setPassphrase] = useState('')
  const [again, setAgain] = useState('')
  // the gate is where the keystore is asked for: what goes wrong in it is said in it
  const { busy, error, run, setError } = useAct({ gated: false })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (first && [...passphrase].length < state.minPassphrase) return setError('short')
    if (first && passphrase !== again) return setError('again')
    void run(() => (first ? api.create(passphrase) : api.unlock(passphrase))).then((out) => out !== undefined && onOpen())
  }
  // A forgotten passphrase has one way out, and the gate is where it is found:
  // the keystore is set aside, kept whole on the computer, and this gate becomes
  // the one of the first day. It says where the file went, for the day the
  // passphrase comes back.
  const [forgetting, setForgetting] = useState(false)
  const [aside, setAside] = useState('')
  const starting = useAct({ gated: false })
  const startAgain = () =>
    void starting.run(() => api.setAside()).then((out) => {
      if (!out) return
      setAside(out.path)
      setForgetting(false)
      setPassphrase('')
      setAgain('')
      setError(null)
      onOpen()
    })
  return (
    <>
      <form onSubmit={submit} className="grid w-full max-w-sm gap-5">
        <div>
          <h1 className="text-[2rem]">{t(first ? 'setup.title' : 'lock.title')}</h1>
          <p className="mt-2 text-ink-2">{t(first ? 'setup.lead' : 'lock.lead')}</p>
        </div>
        {first && aside && (
          <Notice title={t('forgotten.done')}>
            <p className="mono selectable text-sm break-all" dir="ltr">
              {aside}
            </p>
            <p className="mt-1.5">{t('forgotten.done.text')}</p>
          </Notice>
        )}
        {!!waiting && <Notice tone="pending">{t('lock.waiting', { count: waiting })}</Notice>}
        <Field label={t('lock.passphrase')} hint={first ? t('first.hint', { min: state.minPassphrase }) : undefined}>
          {(f) => <Input {...f} type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} autoFocus required autoComplete="off" />}
        </Field>
        {first && <Field label={t('first.again')}>{(f) => <Input {...f} type="password" value={again} onChange={(e) => setAgain(e.target.value)} required autoComplete="off" />}</Field>}
        {first && <p className="text-sm text-ink-3">{t('first.warning')}</p>}
        {error && <Notice tone="alert">{problem(error, { min: state.minPassphrase })}</Notice>}
        <div className="flex flex-wrap gap-2">
          <Button type="submit" size="large" busy={busy}>
            {t(first ? 'first.submit' : 'lock.submit')}
          </Button>
          {onLater && (
            <Button size="large" variant="quiet" onClick={onLater}>
              {t('gate.later')}
            </Button>
          )}
        </div>
        {!first && (
          <div>
            <Button variant="quiet" size="small" className="-ms-3.5" onClick={() => setForgetting(true)}>
              {t('lock.forgotten')}
            </Button>
          </div>
        )}
      </form>
      {/* said before anything is done: what is lost, what is kept, and what comes after */}
      <Dialog open={forgetting} onClose={() => setForgetting(false)} title={t('forgotten.title')}>
        <div className="grid gap-4">
          <p>{t('forgotten.lost')}</p>
          <p>{t('forgotten.aside')}</p>
          <p className="text-ink-2">{t('forgotten.next')}</p>
          {starting.error && <Notice tone="alert">{problem(starting.error)}</Notice>}
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="quiet" onClick={() => setForgetting(false)} disabled={starting.busy}>
              {t('action.cancel')}
            </Button>
            <Button variant="danger" onClick={startAgain} busy={starting.busy}>
              {t('forgotten.submit')}
            </Button>
          </div>
        </div>
      </Dialog>
    </>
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

function Window({ state, reload, setLang }: { state: State; reload: () => void; setLang: (lang: Lang) => void }) {
  const { t, lang } = useI18n()
  const problem = useProblem()
  const [section, setSection] = useState<Section>('open')
  // The file that is open. The window holds it, with the copy being prepared of
  // it, so that both are as the person left them when they come back from
  // another section. It goes when another file is opened, when the person
  // closes it, or when the lock falls.
  const [opened, setOpened] = useState<Inspection | null>(null)
  // the copy to share of it: its choices once begun, and whether it is the one on screen
  const [draft, setDraft] = useState<CopyDraft | null>(null)
  const [sharing, setSharing] = useState(false)
  // the file handed to the seal
  const [toSeal, setToSeal] = useState<Inspection | null>(null)
  const [keys, setKeys] = useState<Key[]>([])
  // the passphrase asked from the rail, by an act that needs the keys, or because other software waits; the requests the person put off
  const [asked, setAsked] = useState(false)
  const [later, setLater] = useState('')
  const [hidden, setHidden] = useState<string | null>(null)
  const dropping = useAct({ gated: false })
  const reloadKeys = useCallback(() => void api.keys().then(setKeys, () => {}), [])

  // Where the person was on the reading screen and on the copy: found again on the way back.
  const scroller = useRef<HTMLElement>(null)
  const places = useRef({ read: 0, share: 0 })
  const pane = section !== 'open' ? section : sharing && opened && draft ? 'share' : 'read'
  const leave = () => {
    if ((pane === 'read' || pane === 'share') && scroller.current) places.current[pane] = scroller.current.scrollTop
  }
  useLayoutEffect(() => {
    if (scroller.current) scroller.current.scrollTop = pane === 'read' || pane === 'share' ? places.current[pane] : 0
  }, [pane])

  // The acts that wait for the keystore: each is answered once the keys are open, or when the person puts the passphrase off.
  const waiters = useRef<((open: boolean) => void)[]>([])
  const unlocked = useRef(state.unlocked)
  const settle = useCallback((open: boolean) => {
    const all = waiters.current
    waiters.current = []
    for (const answer of all) answer(open)
  }, [])
  const askKeys = useCallback(
    () =>
      unlocked.current
        ? Promise.resolve(true)
        : new Promise<boolean>((answer) => {
            waiters.current.push(answer)
            setAsked(true)
          }),
    [],
  )

  // The lock falls (by hand, or after the delay): the window goes back to
  // reading, and nothing that needed the keys stays on it. The application
  // forgets the open files with the lock, the one being read too: a screen left
  // alone does not go on showing someone's payslips. The reading screen is
  // empty again.
  const was = useRef(state.unlocked)
  useEffect(() => {
    unlocked.current = state.unlocked
    if (was.current && !state.unlocked) {
      places.current = { read: 0, share: 0 }
      setSection('open')
      setOpened(null)
      setDraft(null)
      setSharing(false)
      setToSeal(null)
      setKeys([])
    }
    if (state.unlocked) {
      setAsked(false)
      reloadKeys()
      settle(true)
    }
    was.current = state.unlocked
  }, [state.unlocked, reloadKeys, settle])

  // Nobody was there for the delay: the application put the open files down,
  // whatever the state of the keys, and says so by this count. What the window
  // showed of a file goes with it, and the reading screen is empty again.
  const closedAt = useRef(state.closed)
  useEffect(() => {
    if (closedAt.current === state.closed) return
    closedAt.current = state.closed
    if (!opened && !toSeal) return
    places.current = { read: 0, share: 0 }
    setSection('open')
    setOpened(null)
    setDraft(null)
    setSharing(false)
    setToSeal(null)
    // only the count says that the files were put down
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.closed])

  /** Another section of the rail. The open file stays as it is; the file handed to the seal is put down. */
  const go = (next: Section) => {
    leave()
    setToSeal(null)
    setSection(next)
  }
  /** The copy begun of the open file is put down, and the application forgets the one it made. */
  const dropDraft = () => {
    if (draft?.copy) void api.close(draft.copy.id).catch(() => {})
    setDraft(null)
    setSharing(false)
  }
  /** The open file gives way: to another, or to none. The application forgets the one that goes, and the copy begun of it goes with it. */
  const show = (next: Inspection | null) => {
    if (opened?.id !== next?.id) {
      if (opened) void api.close(opened.id).catch(() => {})
      places.current = { read: 0, share: 0 }
      dropDraft()
    } else {
      leave()
      setSharing(false)
    }
    setOpened(next)
  }
  /** A file that comes in is read first. From there the person goes on to what it allows: a copy to share, or, once a keystore exists, its seal. */
  const read = (file: Inspection) => {
    setToSeal(null)
    show(file)
    setSection('open')
  }
  /** The open file goes to the seal. The keystore is asked for first when it is locked, and the person lands on the seal once it is open. */
  const seal = (file: Inspection) =>
    void askKeys().then((open) => {
      if (!open) return
      places.current = { read: 0, share: 0 }
      dropDraft()
      setOpened(null)
      setToSeal(file)
      setSection('seal')
    })
  // a file dropped anywhere on the window; the places made for a file take theirs first
  const dropAnywhere = (e: DragEvent) => {
    e.preventDefault()
    const file = e.dataTransfer.files[0]
    if (file) void dropping.run(() => api.open(file)).then((in_) => in_ && read(in_))
  }

  const ids = state.requests.map((r) => r.id).join(' ')
  const waitingCount = state.requests.length
  // other software waits and the keys are closed: the passphrase is asked for, as it always was
  const gateOver = !state.unlocked && (asked || (waitingCount > 0 && later !== ids))
  // the first request that waits is shown; going to the keys to make one puts it aside for a moment
  const request = state.unlocked ? state.requests.find((r) => r.id !== hidden) : undefined
  const locked = waits(section, state)
  const current = section

  // what the reading screen says of sealing before a keystore was ever made: one line, one act
  const sealing = state.exists ? null : (
    <div className="mt-8 flex flex-wrap items-center justify-between gap-x-8 gap-y-3 border-t border-paper-3 pt-5">
      <p className="max-w-xl text-ink-2">{t('open.sealing')}</p>
      <Button variant="outline" onClick={() => go('keys')}>
        {t('setup.go')}
      </Button>
    </div>
  )

  const content = (
    <div className="flex h-full" onDragOver={(e) => e.dataTransfer.types.includes('Files') && e.preventDefault()} onDrop={dropAnywhere}>
      <aside className="relative isolate flex w-60 shrink-0 flex-col overflow-hidden bg-night text-paper">
        <Rosette className="pointer-events-none absolute -start-44 -bottom-44 -z-10 text-brass opacity-30" size={440} />
        <div className="flex items-center gap-3 px-5 pt-6 pb-7">
          <Seal size={36} tone="light" />
          <span className="font-display text-lg font-semibold">{t('app.name')}</span>
        </div>
        <nav aria-label={t('nav.label')} className="grid gap-0.5 px-3">
          {RAIL.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => go(id)}
              aria-current={current === id ? 'page' : undefined}
              className={cx(
                'relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-start text-[0.95rem] transition-colors before:absolute before:inset-y-2.5 before:start-0 before:w-0.5 before:rounded-full before:bg-brass-light before:transition-transform before:duration-300',
                current === id ? 'bg-white/[0.07] font-medium text-paper before:scale-y-100' : 'text-paper/65 before:scale-y-0 hover:bg-white/[0.04] hover:text-paper',
              )}
            >
              <Icon className="size-[1.1rem] shrink-0" strokeWidth={1.7} aria-hidden="true" />
              {t(label)}
              {waits(id, state) && (
                <>
                  <Lock className="ms-auto size-3.5 shrink-0 opacity-55" strokeWidth={1.7} aria-hidden="true" />
                  <span className="sr-only">, {t('nav.locked')}</span>
                </>
              )}
            </button>
          ))}
        </nav>
        <div className="mt-auto grid gap-3 px-5 pb-5">
          <p className="text-xs text-paper/50">{state.unlocked ? (state.apiRunning ? t('rail.api.on', { port: state.port }) : t('rail.api.off')) : t(state.exists ? 'rail.locked' : 'rail.none')}</p>
          <div className="flex items-center justify-between gap-2">
            {/* the lock is worked from here once there is a keystore; before that, sealing is set up from the reading screen */}
            {state.unlocked ? (
              <Button variant="quiet" size="small" className="min-w-0 flex-1 justify-start bg-white/[0.06] text-paper hover:bg-white/[0.12]" onClick={() => void api.lock().then(reload)}>
                <Lock aria-hidden="true" />
                {t('nav.lock')}
              </Button>
            ) : state.exists ? (
              <Button variant="quiet" size="small" className="min-w-0 flex-1 justify-start bg-white/[0.06] text-paper hover:bg-white/[0.12]" onClick={() => setAsked(true)}>
                <LockOpen aria-hidden="true" />
                {t('lock.submit')}
              </Button>
            ) : (
              <span />
            )}
            {/* the language is the reader's to choose, whatever the state of the keystore */}
            <div role="group" aria-label={t('settings.language')} className="inline-flex shrink-0 rounded-lg p-0.5 ring-1 ring-white/15">
              {(['en', 'ar'] as const).map((code) => (
                <button key={code} type="button" lang={code} aria-pressed={lang === code} onClick={() => setLang(code)} className={cx('rounded-md px-2 py-1 text-xs font-medium transition-colors', lang === code ? 'bg-paper text-night' : 'text-paper/65 hover:text-paper')}>
                  {code === 'en' ? 'EN' : 'ع'}
                </button>
              ))}
            </div>
          </div>
        </div>
      </aside>
      <main ref={scroller} className="min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-5xl px-10 py-9">
          {dropping.error && (
            <Notice tone="alert" className="mb-6">
              {problem(dropping.error)}
            </Notice>
          )}
          {/* One screen at a time. The open file and the copy begun of it are held by the window, so each comes back as the person left it. */}
          <div key={`${pane} ${locked}`}>
            {locked ? (
              <div className="enter">
                <Gate state={state} onOpen={reload} />
              </div>
            ) : (
              <>
                {pane === 'read' && (
                  <OpenScreen
                    native={state.native}
                    file={opened}
                    onFile={read}
                    onClose={() => show(null)}
                    onShare={() => {
                      if (!opened) return
                      leave()
                      setDraft((was) => was ?? newDraft(opened))
                      setSharing(true)
                    }}
                    onSeal={state.exists ? seal : undefined}
                    below={sealing}
                  />
                )}
                {pane === 'share' && opened && draft && (
                  <ShareScreen
                    native={state.native}
                    given={opened}
                    draft={draft}
                    onDraft={(change) => setDraft((was) => (was ? change(was) : was))}
                    onBack={() => {
                      leave()
                      setSharing(false)
                    }}
                  />
                )}
                {pane === 'seal' && <SealScreen native={state.native} keys={keys} given={toSeal} onKeys={() => go('keys')} onVerify={read} />}
                {pane === 'keys' && <KeysScreen keys={keys} reload={reloadKeys} />}
                {pane === 'prove' && <ProveScreen />}
                {pane === 'journal' && <JournalScreen />}
                {pane === 'settings' && <SettingsScreen state={state} reload={reload} reloadKeys={reloadKeys} />}
              </>
            )}
          </div>
        </div>
      </main>
      {gateOver && (
        <div className="fixed inset-0 z-50 grid place-items-center bg-night/55 p-6 backdrop-blur-[2px]" role="dialog" aria-modal="true">
          <div className="rise w-full max-w-md rounded-3xl border border-paper-3 bg-paper p-8 shadow-2xl">
            <Gate
              state={state}
              onOpen={reload}
              waiting={waitingCount}
              onLater={() => {
                setAsked(false)
                setLater(ids)
                settle(false)
              }}
            />
          </div>
        </div>
      )}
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
  // every act of the window can ask for the keystore through this, and go on once it is open
  return <KeysGate.Provider value={askKeys}>{content}</KeysGate.Provider>
}

export default function App() {
  const [state, setState] = useState<State | null>(null)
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
  // A hand on the window keeps the keystore open and the file being read on
  // screen; a window left alone lets the one lock and the other close. Reading
  // is done with the wheel and the pointer as much as with clicks and keys.
  const last = useRef(0)
  useEffect(() => {
    const touch = () => {
      if (Date.now() - last.current < 20_000) return
      last.current = Date.now()
      void api.touch().catch(() => {})
    }
    const signs = ['pointerdown', 'pointermove', 'wheel', 'keydown'] as const
    for (const sign of signs) window.addEventListener(sign, touch, { passive: true })
    return () => {
      for (const sign of signs) window.removeEventListener(sign, touch)
    }
  }, [])
  // the language is kept as the setting; it is the one thing a locked keystore lets change
  const setLang = useCallback(
    (lang: Lang) => {
      if (!state) return
      const s = state.settings
      setState({ ...state, settings: { ...s, lang } })
      void api.saveSettings({ lang, lockMinutes: s.lockMinutes, api: s.api }).then(reload, reload)
    },
    [state, reload],
  )
  if (!state) return <div className="grid h-full place-items-center">{down && <p className="text-ink-3">AOS Signer</p>}</div>
  return (
    <I18nProvider lang={state.settings.lang} setLang={setLang}>
      <Window state={state} reload={reload} setLang={setLang} />
    </I18nProvider>
  )
}
