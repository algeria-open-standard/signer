import { Check } from 'lucide-react'
import { useEffect, useState } from 'react'

import { Button, Notice, Status } from '@/design/ui'
import { api, download, type Inspection, type Key } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { DropZone, FileSheet, Head, KeyChoice, Verdict, Whose, bestKey, canSealWith, useAct, useProblem, verdictOf } from '@/parts/file'

/** Saving an open file: the dialog of the system in the window, the browser's own download in development. */
export function useSave(native: boolean) {
  const [saved, setSaved] = useState(false)
  const { busy, error, run } = useAct()
  const save = (file: Inspection) =>
    void run(async () => {
      if (!native) {
        const res = await fetch(`/ui/files/${file.id}/bytes`)
        download(file.name, await res.blob())
        return setSaved(true)
      }
      const done = await api.save(file.id)
      if (done.saved) setSaved(true)
    })
  return { save, saved, busy, error, reset: () => setSaved(false) }
}

/**
 * Sealing a file. The file is shown first: whose it is, who issued it, what
 * its segments bear. The seal is then set on its last segment, and the file is
 * read again before it is handed back.
 */
export function SealScreen({ native, keys, given, onVerify, onKeys }: { native: boolean; keys: Key[]; given?: Inspection | null; onVerify: (file: Inspection) => void; onKeys: () => void }) {
  const { t } = useI18n()
  const problem = useProblem()
  const [file, setFile] = useState<Inspection | null>(given ?? null)
  const [sealed, setSealed] = useState<Inspection | null>(null)
  const [kid, setKid] = useState('')
  const sealing = useAct()
  const saving = useSave(native)
  const usable = keys.filter((k) => !k.replacedAt)

  useEffect(() => {
    if (file) setKid(bestKey(file, keys))
    // the choice is proposed when a file comes in, then left to the person
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [file?.id])

  const start = (next: Inspection | null) => {
    if (file) void api.close(file.id).catch(() => {})
    setFile(next)
    setSealed(null)
    saving.reset()
    sealing.setError(null)
  }
  const seal = () => file && void sealing.run(() => api.seal(file.id, kid)).then((out) => out && setSealed(out))

  if (!file)
    return (
      <div className="enter">
        <Head title={t('seal.title')} lead={t('seal.lead')} />
        <DropZone onFile={start} native={native} />
      </div>
    )

  const shown = sealed ?? file
  return (
    <div className="enter">
      <Head title={t('seal.title')} lead={t('seal.lead')} />
      <div className="grid items-start gap-9 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <FileSheet
          file={shown}
          fresh={!!sealed}
          note={
            sealed ? (
              <Status tone="ok" icon={Check} className="rise shrink-0">
                {t('seal.done')}
              </Status>
            ) : undefined
          }
        />
        <div className="grid gap-6">
          <Whose file={shown} />
          {sealed ? (
            <>
              <p className="text-ink-2">{t('seal.done.text')}</p>
              <div className="flex flex-wrap items-center gap-3">
                <Button onClick={() => saving.save(sealed)} busy={saving.busy}>
                  {t('seal.save')}
                </Button>
                <Button variant="outline" onClick={() => start(null)}>
                  {t('seal.another')}
                </Button>
                {saving.saved && (
                  <Status tone="ok" icon={Check}>
                    {t('action.saved')}
                  </Status>
                )}
              </div>
              {saving.error && <Notice tone="alert">{problem(saving.error)}</Notice>}
            </>
          ) : !file.canSeal ? (
            <>
              <Notice tone={file.whyNot === 'sealed' ? 'neutral' : 'alert'} title={t(file.whyNot === 'sealed' ? 'seal.already' : 'seal.invalid')}>
                {t(file.whyNot === 'sealed' ? 'seal.already.fix' : 'seal.invalid.fix')}
              </Notice>
              <div className="flex flex-wrap gap-3">
                <Button onClick={() => onVerify(file)}>{t('seal.already.go')}</Button>
                <Button variant="outline" onClick={() => start(null)}>
                  {t('seal.other')}
                </Button>
              </div>
            </>
          ) : usable.length === 0 ? (
            <>
              <Notice tone="pending" title={t('seal.nokey')}>
                {t('seal.nokey.fix')}
              </Notice>
              <div>
                <Button onClick={onKeys}>{t('seal.nokey.go')}</Button>
              </div>
            </>
          ) : (
            <>
              <KeyChoice file={file} keys={keys} value={kid} onChange={setKid} />
              <p className="text-sm text-ink-3">{t('seal.what', { issuer: file.issuer?.name ?? '' })}</p>
              {sealing.error && <Notice tone="alert">{problem(sealing.error)}</Notice>}
              <div className="flex flex-wrap gap-3">
                <Button size="large" variant="danger" onClick={seal} busy={sealing.busy} disabled={!canSealWith(file, kid)}>
                  {t('seal.submit')}
                </Button>
                <Button size="large" variant="quiet" onClick={() => start(null)}>
                  {t('seal.other')}
                </Button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  )
}

/** Verifying a file: the seals, then three answers kept apart, then the segments. */
export function VerifyScreen({ native, given }: { native: boolean; given?: Inspection | null }) {
  const { t } = useI18n()
  const [file, setFile] = useState<Inspection | null>(given ?? null)
  useEffect(() => setFile(given ?? null), [given])
  if (!file)
    return (
      <div className="enter">
        <Head title={t('verify.title')} lead={t('verify.lead')} />
        <DropZone onFile={setFile} native={native} />
      </div>
    )
  const verdict = verdictOf(file.report)
  return (
    <div className="enter">
      <Head title={t('verify.title')}>
        <Button variant="outline" onClick={() => setFile(null)}>
          {t('verify.another')}
        </Button>
      </Head>
      <div className="grid items-start gap-10 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,0.85fr)]">
        <Verdict file={file} />
        <div className="grid gap-6">
          <FileSheet file={file} note={<Status tone={verdict.tone}>{t(`verdict.${verdict.key}`)}</Status>} />
          <Whose file={file} />
        </div>
      </div>
    </div>
  )
}
