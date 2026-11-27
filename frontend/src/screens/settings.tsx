import { Check } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'

import { Button, Dialog, Field, Input, Notice, Select, Status } from '@/design/ui'
import { api, download, type State } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { Head, useAct, useProblem } from '@/parts/file'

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

export function SettingsScreen({ state, reload, reloadKeys }: { state: State; reload: () => void; reloadKeys: () => void }) {
  const { t, date } = useI18n()
  const problem = useProblem()
  const s = state.settings
  const [directory, setDirectory] = useState(s.directory)
  const [note, setNote] = useState<string | null>(null)
  const [dialog, setDialog] = useState<'restore' | 'passphrase' | null>(null)
  const { error, run } = useAct()
  const save = (change: Partial<typeof s>) => void run(() => api.saveSettings({ lang: s.lang, lockMinutes: s.lockMinutes, api: s.api, directory: s.directory, ...change })).then(reload)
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
        <Row title={t('settings.lock')}>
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
        <Row title={t('settings.directory')} text={t('settings.directory.hint')}>
          <form
            className="flex max-w-xl items-start gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              save({ directory })
            }}
          >
            <Input value={directory} onChange={(e) => setDirectory(e.target.value)} placeholder="https://" dir="ltr" aria-label={t('settings.directory')} className="mono text-sm" />
            <Button type="submit" variant="outline" disabled={directory.trim() === s.directory}>
              {t('action.save')}
            </Button>
          </form>
        </Row>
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
      </div>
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
