import { Check } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'

import { Button, Dialog, Field, Input, Notice, Select, Status } from '@/design/ui'
import { api, download, type DirectoryLook, type Settings, type State } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { Head, useAct, useKeysGate, useProblem } from '@/parts/file'

function Row({ title, text, children }: { title: string; text?: string; children: ReactNode }) {
  return (
    <section className="grid gap-x-10 gap-y-3 py-6 md:grid-cols-[15rem_minmax(0,1fr)]">
      <div>
        <h2 className="text-lg">{title}</h2>
        {text && <p className="mt-1 text-sm text-ink-3">{text}</p>}
      </div>
      <div className="min-w-0">{children}</div>
    </section>
  )
}

function Pairing() {
  const { t } = useI18n()
  const [code, setCode] = useState<{ code: string; expires: string } | null>(null)
  const [left, setLeft] = useState(0)
  useEffect(() => {
    if (!code) return
    const tick = () => {
      const seconds = Math.max(0, Math.round((Date.parse(code.expires) - Date.now()) / 1000))
      setLeft(seconds)
      if (seconds === 0) setCode(null)
    }
    tick()
    const timer = window.setInterval(tick, 1000)
    return () => window.clearInterval(timer)
  }, [code])
  return (
    <div className="mt-4">
      <Button variant="outline" size="small" onClick={() => void api.pairing().then(setCode)}>
        {t('settings.pair')}
      </Button>
      {code && (
        <div className="rise mt-4">
          <p className="mono selectable text-4xl font-medium tracking-[0.18em] text-forest">
            {code.code.slice(0, 4)} {code.code.slice(4)}
          </p>
          <p className="mt-1 text-sm text-ink-3">
            {t('settings.pair.text')} <span className="mono">{`${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`}</span>
          </p>
        </div>
      )}
    </div>
  )
}

function Restore({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: (added: number) => void }) {
  const { t } = useI18n()
  const problem = useProblem()
  const input = useRef<HTMLInputElement>(null)
  const [backup, setBackup] = useState({ name: '', text: '' })
  const [passphrase, setPassphrase] = useState('')
  const { busy, error, run, setError } = useAct()
  useEffect(() => {
    if (open) {
      setBackup({ name: '', text: '' })
      setPassphrase('')
      setError(null)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])
  const submit = (e: FormEvent) => {
    e.preventDefault()
    void run(() => api.restore(backup.text, passphrase)).then((out) => out && onDone(out.added))
  }
  return (
    <Dialog open={open} onClose={onClose} title={t('settings.restore')}>
      <form onSubmit={submit} className="grid gap-4">
        <div>
          <p className="mb-1.5 text-sm font-medium">{t('settings.restore.file')}</p>
          <div className="flex items-center gap-3">
            <Button variant="outline" onClick={() => input.current?.click()}>
              {t('settings.restore.choose')}
            </Button>
            {backup.name && <span className="mono truncate text-sm text-ink-2">{backup.name}</span>}
          </div>
          <input
            ref={input}
            type="file"
            accept=".json,application/json"
            className="sr-only"
            tabIndex={-1}
            onChange={(e) => {
              const file = e.target.files?.[0]
              if (file) void file.text().then((text) => setBackup({ name: file.name, text }))
            }}
          />
        </div>
        <Field label={t('settings.restore.passphrase')}>{(f) => <Input {...f} type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} required />}</Field>
        {error && <Notice tone="alert">{problem(error)}</Notice>}
        <div className="flex justify-end gap-2">
          <Button variant="quiet" onClick={onClose}>
            {t('action.cancel')}
          </Button>
          <Button type="submit" busy={busy} disabled={!backup.text}>
            {t('settings.restore.submit')}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

function Passphrase({ open, min, onClose, onDone }: { open: boolean; min: number; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n()
  const problem = useProblem()
  const [form, setForm] = useState({ current: '', next: '', again: '' })
  const { busy, error, run, setError } = useAct()
  useEffect(() => {
    if (open) {
      setForm({ current: '', next: '', again: '' })
      setError(null)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if ([...form.next].length < min) return setError('short')
    if (form.next !== form.again) return setError('again')
    void run(() => api.changePassphrase(form.current, form.next)).then((out) => out !== undefined && onDone())
  }
  const field = (name: keyof typeof form, label: string, hint?: string) => (
    <Field label={label} hint={hint}>
      {(f) => <Input {...f} type="password" value={form[name]} onChange={(e) => setForm((x) => ({ ...x, [name]: e.target.value }))} required />}
    </Field>
  )
  return (
    <Dialog open={open} onClose={onClose} title={t('settings.passphrase.change')}>
      <form onSubmit={submit} className="grid gap-4">
        {field('current', t('settings.passphrase.current'))}
        {field('next', t('settings.passphrase.next'), t('first.hint', { min }))}
        {field('again', t('first.again'))}
        {error && <Notice tone="alert">{problem(error, { min })}</Notice>}
        <div className="flex justify-end gap-2">
          <Button variant="quiet" onClick={onClose}>
            {t('action.cancel')}
          </Button>
          <Button type="submit" busy={busy}>
            {t('settings.passphrase.change')}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

/**
 * The key directory. It is known by the key it seals with: that key is looked
 * at once, confirmed by the person, and kept. Nothing the directory says is
 * believed under another key until the person confirms that one too.
 *
 * The directory decides whose seals are believed, so a locked keystore lets it
 * be read and checked, never changed: confirming a key, removing the directory
 * or forgetting an earlier key asks for the passphrase in place, and goes on
 * once it is given (the application itself refuses until then).
 */
function DirectorySetting({ settings: s, reload }: { settings: Settings; reload: () => void }) {
  const { t, date } = useI18n()
  const problem = useProblem()
  const [address, setAddress] = useState(s.directory)
  const [look, setLook] = useState<DirectoryLook | null>(null)
  const [checked, setChecked] = useState<'same' | 'changed' | 'unreachable' | null>(null)
  const { busy, error, run, setError } = useAct()
  const current = s.directory ? s.directories.find((d) => d.kid === s.directoryKey) : undefined
  const earlier = s.directories.filter((d) => d !== current)

  const lookAt = (where: string) =>
    void run(() => api.lookDirectory(where)).then((out) => {
      if (!out) return
      setLook(out)
      setChecked(null)
    })
  const confirm = () =>
    look &&
    void run(() => api.pinDirectory(look.address, look.jwk)).then((out) => {
      if (out === undefined) return
      setAddress(look.address)
      setLook(null)
      reload()
    })
  const remove = () =>
    void run(() => api.clearDirectory()).then((out) => {
      if (out === undefined) return
      setAddress('')
      setChecked(null)
      setLook(null)
      reload()
    })
  const check = () => void run(() => api.checkDirectory()).then((out) => out && out.state !== 'none' && setChecked(out.state))

  return (
    <div className="grid max-w-2xl gap-4">
      {current ? (
        <>
          <dl className="divide-y divide-paper-3 border-y border-paper-3 text-[0.95rem]">
            <div className="grid grid-cols-[9rem_minmax(0,1fr)] gap-x-4 py-2.5">
              <dt className="text-ink-3">{t('settings.directory.address')}</dt>
              <dd className="mono selectable min-w-0 truncate text-sm" dir="ltr">
                {s.directory}
              </dd>
            </div>
            <div className="grid grid-cols-[9rem_minmax(0,1fr)] gap-x-4 py-2.5">
              <dt className="text-ink-3">{t('settings.directory.key', { date: date(current.pinnedAt) })}</dt>
              <dd className="mono selectable min-w-0 text-sm break-all" dir="ltr">
                {current.kid}
              </dd>
            </div>
          </dl>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="small" onClick={check} busy={busy}>
              {t('settings.directory.check')}
            </Button>
            <Button variant="quiet" size="small" onClick={remove}>
              {t('settings.directory.remove')}
            </Button>
            {checked === 'same' && (
              <Status tone="ok" icon={Check}>
                {t('settings.directory.same')}
              </Status>
            )}
          </div>
          {checked === 'changed' && !look && (
            <Notice tone="pending" title={t('settings.directory.changed')}>
              <Button size="small" variant="outline" className="mt-2" onClick={() => lookAt(s.directory)}>
                {t('settings.directory.changed.go')}
              </Button>
            </Notice>
          )}
          {checked === 'unreachable' && <Notice tone="alert">{t('settings.directory.unreachable')}</Notice>}
        </>
      ) : (
        <>
          {s.directory && !look && <Notice tone="pending">{t('settings.directory.unconfirmed')}</Notice>}
          <form
            className="flex items-start gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              setError(null)
              lookAt(address)
            }}
          >
            <Input value={address} onChange={(e) => setAddress(e.target.value)} placeholder="https://" dir="ltr" aria-label={t('settings.directory.address')} className="mono text-sm" />
            <Button type="submit" variant="outline" busy={busy} disabled={address.trim() === ''}>
              {t('settings.directory.look')}
            </Button>
            {s.directory && (
              <Button variant="quiet" onClick={remove}>
                {t('settings.remove')}
              </Button>
            )}
          </form>
        </>
      )}
      {error && <Notice tone="alert">{problem(error)}</Notice>}
      {/* the key the directory shows, before anything of it is believed */}
      {look && (
        <div className="rise rounded-(--radius-card) border border-brass/60 bg-white/70 p-5">
          <h3 className="text-lg">{t('settings.directory.confirm.title')}</h3>
          <p className="mt-1.5 text-sm text-ink-2">{t('settings.directory.confirm.text', { name: look.name })}</p>
          <p className="mono selectable mt-4 text-[1.05rem] font-medium break-all text-forest" dir="ltr">
            {look.kid}
          </p>
          <div className="mt-5 flex flex-wrap gap-2">
            <Button onClick={confirm} busy={busy}>
              {t('settings.directory.confirm')}
            </Button>
            <Button variant="quiet" onClick={() => setLook(null)}>
              {t('action.cancel')}
            </Button>
          </div>
        </div>
      )}
      <p className="text-sm text-ink-3">{t('settings.directory.change')}</p>
      {earlier.length > 0 && (
        <div>
          <h3 className="font-sans text-sm font-semibold tracking-normal">{t('settings.directory.earlier')}</h3>
          <p className="text-sm text-ink-3">{t('settings.directory.earlier.text')}</p>
          <ul className="mt-2 divide-y divide-paper-3 border-y border-paper-3">
            {earlier.map((d) => (
              <li key={d.kid} className="flex items-center justify-between gap-4 py-2.5">
                <span className="min-w-0">
                  <span className="mono selectable block truncate text-sm" dir="ltr">
                    {d.kid}
                  </span>
                  <span className="text-sm text-ink-3" dir="ltr">
                    {d.address}
                  </span>
                </span>
                <Button variant="quiet" size="small" onClick={() => void run(() => api.forgetDirectoryKey(d.kid)).then((out) => out !== undefined && reload())}>
                  {t('settings.directory.forget')}
                </Button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

export function SettingsScreen({ state, reload, reloadKeys }: { state: State; reload: () => void; reloadKeys: () => void }) {
  const { t, date } = useI18n()
  const problem = useProblem()
  const s = state.settings
  // Before a keystore is made the settings are the reader's: the language and the directory; the rest comes with sealing.
  // With a keystore locked, the same two are shown, the directory to be read; the rest waits for the passphrase.
  const closed = state.exists && !state.unlocked
  const sealing = state.exists && state.unlocked
  const askKeys = useKeysGate()
  const [note, setNote] = useState<string | null>(null)
  const [dialog, setDialog] = useState<'restore' | 'passphrase' | null>(null)
  const { error, run } = useAct()
  const save = (change: Partial<Pick<typeof s, 'lang' | 'lockMinutes' | 'api'>>) => void run(() => api.saveSettings({ lang: s.lang, lockMinutes: s.lockMinutes, api: s.api, ...change })).then(reload)
  const backup = () =>
    void run(() => api.backup()).then((out) => {
      if (!out) return
      if (!out.saved && out.content) download(out.name ?? 'aos-signer-keys.backup.json', out.content)
      if (out.saved || out.content) setNote(t('settings.backup.saved'))
    })
  return (
    <div className="enter">
      <Head title={t('settings.title')} lead={t('settings.lead')} />
      {error && (
        <Notice tone="alert" className="mb-4">
          {problem(error)}
        </Notice>
      )}
      <div className="divide-y divide-paper-3 border-y border-paper-3">
        <Row title={t('settings.language')}>
          <div role="group" aria-label={t('settings.language')} className="inline-flex rounded-lg p-0.5 ring-1 ring-ink/12">
            {(['en', 'ar'] as const).map((code) => (
              <button key={code} type="button" lang={code} aria-pressed={s.lang === code} onClick={() => save({ lang: code })} className={`rounded-md px-4 py-1.5 text-sm font-medium transition-colors ${s.lang === code ? 'bg-ink text-paper' : 'text-ink-2 hover:text-ink'}`}>
                {code === 'en' ? 'English' : 'العربية'}
              </button>
            ))}
          </div>
        </Row>
        {sealing && (
          <>
            <Row title={t('settings.lock')} text={t('settings.lock.text')}>
              <Select value={s.lockMinutes} onChange={(e) => save({ lockMinutes: Number(e.target.value) })} className="max-w-56" aria-label={t('settings.lock')}>
                {[5, 10, 15, 30, 60].map((n) => (
                  <option key={n} value={n}>
                    {t('settings.minutes', { n })}
                  </option>
                ))}
              </Select>
            </Row>
            <Row title={t('settings.api')} text={t('settings.api.text')}>
              <label className="flex items-center gap-3">
                <input type="checkbox" checked={s.api} onChange={(e) => save({ api: e.target.checked })} className="size-4 accent-forest" />
                <span className="font-medium">{t('settings.api.on')}</span>
              </label>
              {s.api && (
                <p className="mt-3 text-sm text-ink-3">
                  {t('settings.api.address')} <span className="mono selectable text-ink-2">http://127.0.0.1:{state.port}</span>
                </p>
              )}
              {s.api && !state.apiRunning && (
                <Notice tone="alert" className="mt-3">
                  {t('settings.api.busy', { port: state.port })}
                </Notice>
              )}
              <h3 className="mt-6 font-sans text-sm font-semibold tracking-normal">{t('settings.requesters')}</h3>
              {s.requesters.length === 0 ? (
                <p className="mt-1 text-sm text-ink-3">{t('settings.requesters.none')}</p>
              ) : (
                <ul className="mt-2 divide-y divide-paper-3 border-y border-paper-3">
                  {s.requesters.map((r) => (
                    <li key={r.id} className="flex items-center justify-between gap-4 py-2.5">
                      <span className="min-w-0">
                        <span className="selectable block truncate font-medium" dir="ltr">
                          {r.name}
                        </span>
                        <span className="text-sm text-ink-3">
                          {t(`settings.requester.${r.kind}`)}, {date(r.allowedAt)}
                        </span>
                      </span>
                      <Button variant="quiet" size="small" onClick={() => void api.forget(r.id).then(reload)}>
                        {t('settings.remove')}
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
              <Pairing />
            </Row>
          </>
        )}
        <Row title={t('settings.directory')} text={t('settings.directory.hint')}>
          <DirectorySetting settings={s} reload={reload} />
        </Row>
        {sealing && (
          <>
            <Row title={t('settings.backup')} text={t('settings.backup.text')}>
              <div className="flex flex-wrap items-center gap-2">
                <Button variant="outline" onClick={backup}>
                  {t('settings.backup.save')}
                </Button>
                <Button variant="quiet" onClick={() => setDialog('restore')}>
                  {t('settings.restore')}
                </Button>
                {note && (
                  <Status tone="ok" icon={Check}>
                    {note}
                  </Status>
                )}
              </div>
            </Row>
            <Row title={t('settings.passphrase')}>
              <Button variant="outline" onClick={() => setDialog('passphrase')}>
                {t('settings.passphrase.change')}
              </Button>
            </Row>
          </>
        )}
      </div>
      {closed && (
        <div className="mt-6 flex flex-wrap items-center justify-between gap-x-8 gap-y-3">
          <p className="text-ink-2">{t('settings.closed')}</p>
          <Button variant="outline" onClick={() => void askKeys?.()}>
            {t('lock.submit')}
          </Button>
        </div>
      )}
      {!state.exists && <p className="mt-6 text-sm text-ink-3">{t('settings.reading')}</p>}
      {/* the delay is set with the keys; whoever only reads is told what it does to the file they read */}
      {!sealing && <p className="mt-2 text-sm text-ink-3">{t('settings.idle', { n: s.lockMinutes })}</p>}
      <p className="mt-6 text-sm text-ink-3">{t('settings.version', { v: state.version })}</p>
      <Restore
        open={dialog === 'restore'}
        onClose={() => setDialog(null)}
        onDone={(added) => {
          setDialog(null)
          setNote(added > 0 ? t('settings.restore.done', { count: added }) : t('settings.restore.none'))
          reloadKeys()
        }}
      />
      <Passphrase
        open={dialog === 'passphrase'}
        min={state.minPassphrase}
        onClose={() => setDialog(null)}
        onDone={() => {
          setDialog(null)
          setNote(t('settings.passphrase.done'))
        }}
      />
    </div>
  )
}
