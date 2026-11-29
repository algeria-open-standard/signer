import { Check } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'

import { Button, Notice, Status } from '@/design/ui'
import { api, download, type Inspection, type Key } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { DropZone, FileSheet, Head, KeyChoice, Verdict, Whose, WitnessNote, bestKey, canSealWith, useAct, useProblem, verdictOf } from '@/parts/file'
import { Payslips } from '@/parts/payslips'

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
  const witnessing = useAct()
  const saving = useSave(native)
  const usable = keys.filter((k) => !k.replacedAt)

  // a file handed over from elsewhere (dropped on the window, or sent from the reading screen) replaces the one shown
  useEffect(() => {
    if (!given) return
    setFile(given)
    setSealed(null)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [given?.id])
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
    witnessing.setError(null)
  }
  const seal = () => file && void sealing.run(() => api.seal(file.id, kid)).then((out) => out && setSealed(out))
  // the directory is asked again for a seal it did not witness: the file it comes back with replaces the one shown
  const witnessAgain = () =>
    sealed &&
    void witnessing.run(() => api.witness(sealed.id)).then((out) => {
      if (!out) return
      saving.reset()
      setSealed({ ...out, sealed: true })
    })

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
              {/* the date of the seal: witnessed by the directory at once, or said not to be, with what makes it right */}
              {sealed.witness && (
                <WitnessNote witness={sealed.witness}>
                  {sealed.canWitness && (
                    <Button size="small" variant="outline" onClick={witnessAgain} busy={witnessing.busy}>
                      {t('witness.again')}
                    </Button>
                  )}
                </WitnessNote>
              )}
              {witnessing.error && <Notice tone="alert">{problem(witnessing.error)}</Notice>}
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
              {/* a file can be read before it is sealed, or without being sealed at all */}
              <p>
                <button type="button" onClick={() => onVerify(file)} className="link text-sm font-medium text-forest">
                  {t('seal.read')}
                </button>
              </p>
            </>
          )}
        </div>
      </div>
    </div>
  )
}

/**
 * Opening a file: the first screen of the window, and the one way a file comes
 * in to be read. The seals, then three answers kept apart, then the segments,
 * then what the file says. Nothing here needs a key. From the open file the
 * person goes on to what it allows: a copy to share, or, with the keys open,
 * its seal.
 */
export function OpenScreen({
  native,
  file,
  onFile,
  onClose,
  onShare,
  onSeal,
  below,
}: {
  native: boolean
  /** The file that is open. The window holds it, so that it is still there when the person comes back from another section. */
  file: Inspection | null
  onFile: (file: Inspection) => void
  onClose: () => void
  onShare: () => void
  /** Given once a keystore exists: a file whose last segment waits for a seal is then offered one. */
  onSeal?: (file: Inspection) => void
  below?: ReactNode
}) {
  const { t } = useI18n()
  const problem = useProblem()
  const witnessing = useAct()
  const saving = useSave(native)
  // another file: what was said of the one before is put down
  useEffect(() => {
    saving.reset()
    witnessing.setError(null)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [file?.id])
  if (!file)
    return (
      <div className="enter">
        <Head title={t('open.title')} lead={t('open.lead')} />
        <DropZone onFile={onFile} native={native} />
        {below}
      </div>
    )
  const verdict = verdictOf(file.report)
  // a seal made with a key of this computer, whose date is only declared: the directory can still be asked
  // With the keystore locked, the application refuses and the passphrase is asked for in place: the witnessing goes on once it is given.
  const witness = () =>
    void witnessing.run(() => api.witness(file.id)).then((out) => {
      if (!out) return
      saving.reset()
      onFile(out)
    })
  const witnessed = file.witness?.status === 'witnessed'
  return (
    <div className="enter">
      <Head title={t('open.title')}>
        {file.canSeal && onSeal && <Button onClick={() => onSeal(file)}>{t('open.seal')}</Button>}
        {file.hr && file.report.valid && (
          <Button variant={file.canSeal && onSeal ? 'outline' : 'solid'} onClick={onShare}>
            {t('open.share')}
          </Button>
        )}
        <Button variant="outline" onClick={onClose}>
          {t('open.close')}
        </Button>
      </Head>
      <div className="grid items-start gap-10 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,0.85fr)]">
        <Verdict file={file} />
        <div className="grid gap-6">
          <FileSheet file={file} note={<Status tone={verdict.tone}>{t(`verdict.${verdict.key}`)}</Status>} />
          <Whose file={file} />
          {file.witness && !witnessed ? (
            <WitnessNote witness={file.witness}>
              {file.canWitness && (
                <Button size="small" variant="outline" onClick={witness} busy={witnessing.busy}>
                  {t('witness.again')}
                </Button>
              )}
            </WitnessNote>
          ) : file.canWitness ? (
            <Notice tone="neutral" title={t('witness.offer')}>
              {t('witness.offer.text')}
              <div className="mt-3">
                <Button size="small" onClick={witness} busy={witnessing.busy}>
                  {t('witness.again')}
                </Button>
              </div>
            </Notice>
          ) : null}
          {witnessed && file.witness && (
            <>
              <WitnessNote witness={file.witness} />
              <div className="flex flex-wrap items-center gap-3">
                <Button onClick={() => saving.save(file)} busy={saving.busy}>
                  {t('witness.save')}
                </Button>
                {saving.saved && (
                  <Status tone="ok" icon={Check}>
                    {t('action.saved')}
                  </Status>
                )}
              </div>
            </>
          )}
          {(witnessing.error || saving.error) && <Notice tone="alert">{problem(witnessing.error ?? saving.error)}</Notice>}
        </div>
      </div>
      {/* what the file says of salary, under its verdict and never without it */}
      {file.hr && <Payslips hr={file.hr} report={file.report} />}
    </div>
  )
}
