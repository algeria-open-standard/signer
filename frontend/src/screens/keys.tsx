import { Check } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent } from 'react'

import { Seal } from '@/design/motifs'
import { Button, CopyBox, Dialog, Field, Input, Notice, Status, TextArea, cx } from '@/design/ui'
import { api, download, type Challenge, type JournalLine, type Key, type KeyForm } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { Head, useAct, useProblem } from '@/parts/file'

// ---- the keys ----------------------------------------------------------------------------

function KeyDialog({ mode, onClose, onDone }: { mode: 'create' | 'import' | null; onClose: () => void; onDone: (key: Key) => void }) {
  const { t } = useI18n()
  const problem = useProblem()
  const { busy, error, run, setError } = useAct()
  const [form, setForm] = useState({ name: '', company: '', nif: '', rc: '', key: '', file: '' })
  const input = useRef<HTMLInputElement>(null)
  useEffect(() => {
    if (mode) {
      setForm({ name: '', company: '', nif: '', rc: '', key: '', file: '' })
      setError(null)
    }
    // a dialog opens empty
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode])
  const set = (name: keyof typeof form) => (e: { target: { value: string } }) => setForm((f) => ({ ...f, [name]: e.target.value }))
  const submit = (e: FormEvent) => {
    e.preventDefault()
    const body: KeyForm = {
      name: form.name.trim(),
      holder: {
        name: form.company.trim(),
        country: 'DZ',
        identifiers: [
          { scheme: 'dz:nif', value: form.nif.trim() },
          { scheme: 'dz:rc', value: form.rc.trim() },
        ].filter((id) => id.value),
      },
      key: form.key,
    }
    void run(() => (mode === 'import' ? api.importKey(body) : api.createKey(body))).then((key) => key && onDone(key))
  }
  return (
    <Dialog open={mode !== null} onClose={onClose} title={t(mode === 'import' ? 'keyform.import.title' : 'keyform.create.title')}>
      <form onSubmit={submit} className="grid gap-4">
        <p className="text-ink-2">{t(mode === 'import' ? 'keyform.import.text' : 'keyform.create.text')}</p>
        {mode === 'import' && (
          <div>
            <p className="mb-1.5 text-sm font-medium">{t('keyform.file')}</p>
            <div className="flex items-center gap-3">
              <Button variant="outline" onClick={() => input.current?.click()}>
                {t('keyform.file.choose')}
              </Button>
              {form.file && <span className="mono truncate text-sm text-ink-2">{form.file}</span>}
            </div>
            <input
              ref={input}
              type="file"
              accept=".json,application/json"
              className="sr-only"
              tabIndex={-1}
              onChange={(e) => {
                const file = e.target.files?.[0]
                if (file) void file.text().then((text) => setForm((f) => ({ ...f, key: text, file: file.name })))
              }}
            />
          </div>
        )}
        <Field label={t('keyform.name')} hint={t('keyform.name.hint')}>
          {(f) => <Input {...f} value={form.name} onChange={set('name')} required autoFocus />}
        </Field>
        <Field label={t('keyform.company')} hint={t('keyform.company.hint')}>
          {(f) => <Input {...f} value={form.company} onChange={set('company')} required dir="auto" />}
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t('keyform.nif')} optional>
            {(f) => <Input {...f} value={form.nif} onChange={set('nif')} dir="ltr" className="mono" />}
          </Field>
          <Field label={t('keyform.rc')} optional>
            {(f) => <Input {...f} value={form.rc} onChange={set('rc')} dir="ltr" className="mono" />}
          </Field>
        </div>
        <p className="-mt-1 text-sm text-ink-3">{t('keyform.ids.hint')}</p>
        {error && <Notice tone="alert">{problem(error)}</Notice>}
        <div className="mt-1 flex justify-end gap-2">
          <Button variant="quiet" onClick={onClose}>
            {t('action.cancel')}
          </Button>
          <Button type="submit" busy={busy} disabled={mode === 'import' && !form.key}>
            {t(mode === 'import' ? 'keyform.import.submit' : 'keyform.create.submit')}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

function KeyRow({ k, fresh, onChanged }: { k: Key; fresh: boolean; onChanged: () => void }) {
  const { t, date } = useI18n()
  const [exported, setExported] = useState(false)
  const [asking, setAsking] = useState(false)
  const { busy, run } = useAct()
  const save = () =>
    void run(() => api.savePublic(k.kid)).then((out) => {
      if (!out) return
      if (!out.saved && out.content) download(out.name ?? 'key.pub.json', out.content)
      if (out.saved || out.content) setExported(true)
    })
  return (
    <li className={cx('grid gap-x-8 gap-y-4 py-6 md:grid-cols-[minmax(0,1fr)_auto] md:items-start', fresh && 'rise')}>
      <div className="flex min-w-0 gap-4">
        <Seal size={40} tone={k.replacedAt ? 'light' : 'wax'} className={cx('mt-1 shrink-0', k.replacedAt && 'opacity-60')} />
        <div className="min-w-0">
          <h2 className="text-xl">{k.name || t('key.unnamed')}</h2>
          <p className="selectable text-ink-2">
            {k.holder.name || t('key.holder.none')}
          </p>
          {k.holder.identifiers.length > 0 && <p className="mono selectable text-xs text-ink-3">{k.holder.identifiers.map((id) => `${id.scheme} ${id.value}`).join('   ')}</p>}
          <p className="mt-2 flex flex-wrap items-center gap-x-4 text-sm">
            {k.replacedAt ? <Status>{t('key.replaced', { date: date(k.replacedAt) })}</Status> : <Status tone="ok">{t('key.active')}</Status>}
            <span className="text-ink-3">{t(k.imported ? 'key.imported' : 'key.created', { date: date(k.createdAt) })}</span>
          </p>
          <div className="mt-3 max-w-lg">
            <CopyBox label={t('key.id')} text={k.kid} />
          </div>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2 md:flex-col md:items-stretch">
        <Button variant="outline" size="small" onClick={save} busy={busy}>
          {t('key.export')}
        </Button>
        {!k.replacedAt && (
          <Button variant="quiet" size="small" onClick={() => setAsking(true)}>
            {t('key.replace')}
          </Button>
        )}
        {exported && (
          <Status tone="ok" icon={Check} className="md:justify-center">
            {t('key.exported')}
          </Status>
        )}
      </div>
      <Dialog open={asking} onClose={() => setAsking(false)} title={t('key.replace.title')}>
        <p className="text-ink-2">{t('key.replace.text')}</p>
        <div className="mt-6 flex justify-end gap-2">
          <Button variant="quiet" onClick={() => setAsking(false)}>
            {t('action.cancel')}
          </Button>
          <Button variant="danger" onClick={() => void api.replaceKey(k.kid).then(() => (setAsking(false), onChanged()))}>
            {t('key.replace')}
          </Button>
        </div>
      </Dialog>
    </li>
  )
}

export function KeysScreen({ keys, reload }: { keys: Key[]; reload: () => void }) {
  const { t } = useI18n()
  const [dialog, setDialog] = useState<'create' | 'import' | null>(null)
  const [fresh, setFresh] = useState('')
  return (
    <div className="enter">
      <Head title={t('keys.title')} lead={t('keys.lead')}>
        <Button variant="outline" onClick={() => setDialog('import')}>
          {t('keys.import')}
        </Button>
        <Button onClick={() => setDialog('create')}>{t('keys.create')}</Button>
      </Head>
      {keys.length === 0 ? (
        <div className="border-y border-paper-3 py-12">
          <h2 className="text-2xl">{t('keys.none')}</h2>
          <p className="mt-2 max-w-lg text-ink-2">{t('keys.none.text')}</p>
          <Button className="mt-6" onClick={() => setDialog('create')}>
            {t('keys.create')}
          </Button>
        </div>
      ) : (
        <>
          {fresh && (
            <Notice tone="ok" title={t('keys.next')} className="mb-2">
              {t('keys.next.text')}
            </Notice>
          )}
          <ul className="divide-y divide-paper-3 border-y border-paper-3">
            {keys.map((k) => (
              <KeyRow key={k.kid} k={k} fresh={k.kid === fresh} onChanged={reload} />
            ))}
          </ul>
        </>
      )}
      <KeyDialog
        mode={dialog}
        onClose={() => setDialog(null)}
        onDone={(key) => {
          setDialog(null)
          setFresh(key.kid)
          reload()
        }}
      />
    </div>
  )
}

// ---- the proof for a directory -----------------------------------------------------------

export function ProveScreen() {
  const { t, moment } = useI18n()
  const problem = useProblem()
  const [text, setText] = useState('')
  const [read, setRead] = useState<Challenge | null>(null)
  const [proof, setProof] = useState('')
  const { busy, error, run, setError } = useAct()

  // the challenge is read as it is pasted: the person sees what is asked before answering
  useEffect(() => {
    setProof('')
    setRead(null)
    setError(null)
    const pasted = text.trim()
    if (!pasted) return
    let current = true
    api.challenge(pasted).then(
      (c) => current && setRead(c),
      () => current && setError('challenge'),
    )
    return () => {
      current = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text])

  const blocked = read ? (!read.known ? 'other_key' : read.expired ? 'expired' : null) : null
  const row = 'grid grid-cols-[11rem_minmax(0,1fr)] gap-x-4 py-2.5'
  return (
    <div className="enter max-w-2xl">
      <Head title={t('prove.title')} lead={t('prove.lead')} />
      <Field label={t('prove.challenge')} hint={t('prove.challenge.hint')} error={error === 'challenge' ? problem(error) : undefined}>
        {(f) => <TextArea {...f} value={text} onChange={(e) => setText(e.target.value)} dir="ltr" spellCheck={false} className="mono min-h-24 text-[0.8rem]" />}
      </Field>
      {read && (
        <div className="rise mt-7 grid gap-5">
          <dl className="divide-y divide-paper-3 border-y border-paper-3 text-[0.95rem]">
            <div className={row}>
              <dt className="text-ink-3">{t('prove.directory')}</dt>
              <dd className="mono selectable">{read.directory}</dd>
            </div>
            <div className={row}>
              <dt className="text-ink-3">{t('prove.organisation')}</dt>
              <dd className="mono selectable">{read.organisation}</dd>
            </div>
            <div className={row}>
              <dt className="text-ink-3">{t('prove.key')}</dt>
              <dd className="min-w-0">
                {read.known && <span className="block font-medium">{read.keyName || t('key.unnamed')}</span>}
                <span className="mono selectable block truncate text-xs text-ink-3">{read.kid}</span>
              </dd>
            </div>
            <div className={row}>
              <dt className="text-ink-3">{t('prove.expires')}</dt>
              <dd>{moment(read.expires)}</dd>
            </div>
          </dl>
          {blocked ? (
            <Notice tone="alert">{problem(blocked)}</Notice>
          ) : proof ? (
            <div className="rise">
              <CopyBox label={t('prove.proof')} text={proof} wrap />
              <p className="mt-2 text-sm text-ink-3">{t('prove.proof.hint')}</p>
            </div>
          ) : (
            <>
              <p className="text-sm text-ink-3">{t('prove.what')}</p>
              {error && error !== 'challenge' && <Notice tone="alert">{problem(error)}</Notice>}
              <div>
                <Button onClick={() => void run(() => api.prove(text.trim())).then((out) => out && setProof(out.proof))} busy={busy}>
                  {t('prove.submit')}
                </Button>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  )
}

// ---- the journal -------------------------------------------------------------------------

export function JournalScreen() {
  const { t, moment } = useI18n()
  const [lines, setLines] = useState<JournalLine[] | null>(null)
  useEffect(() => {
    void api.journal().then(setLines, () => setLines([]))
  }, [])
  return (
    <div className="enter">
      <Head title={t('journal.title')} lead={t('journal.lead')} />
      {lines && lines.length === 0 && (
        <div className="border-y border-paper-3 py-12">
          <h2 className="text-2xl">{t('journal.none')}</h2>
          <p className="mt-2 text-ink-2">{t('journal.none.text')}</p>
        </div>
      )}
      {lines && lines.length > 0 && (
        <table className="w-full border-y border-paper-3 text-start text-[0.92rem]">
          <thead>
            <tr className="border-b border-paper-3 text-sm text-ink-3 [&>th]:py-2.5 [&>th]:pe-4 [&>th]:text-start [&>th]:font-medium">
              <th>{t('journal.when')}</th>
              <th>{t('journal.person')}</th>
              <th>{t('journal.issuer')}</th>
              <th>{t('journal.key')}</th>
              <th>{t('journal.witness')}</th>
              <th>{t('journal.by')}</th>
            </tr>
          </thead>
          <tbody className="selectable divide-y divide-paper-3 [&_td]:py-3 [&_td]:pe-4 [&_td]:align-top">
            {lines.map((l, i) => (
              <tr key={i}>
                <td className="whitespace-nowrap">
                  {moment(l.at)}
                  {l.act === 'witness' && <span className="block max-w-[11rem] text-xs whitespace-normal text-ink-3">{t('journal.afterwards')}</span>}
                </td>
                <td>
                  <span className="font-medium">{l.person}</span>
                  <span className="mono block max-w-[14rem] truncate text-xs text-ink-3" title={`${t('journal.digest')}: ${l.digest}`}>
                    {l.file}
                  </span>
                </td>
                <td>{l.issuer}</td>
                <td>{l.keyName || t('key.unnamed')}</td>
                {/* whether the directory witnessed the date of the seal: a word, never a colour alone */}
                <td className={l.witness === 'witnessed' ? 'whitespace-nowrap text-forest' : 'text-ink-3'}>{l.witness === 'witnessed' ? moment(l.witnessedAt) : t('journal.witness.none')}</td>
                <td className="max-w-[13rem] truncate">{l.requester || t('journal.window')}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}
