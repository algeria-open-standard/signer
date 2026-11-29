import { Check, FileUp, Minus, X, type LucideIcon } from 'lucide-react'
import { createContext, useContext, useRef, useState, type DragEvent, type ReactNode } from 'react'

import { khatamPath } from '@/design/motifs'
import { Button, Notice, Status, cx, type Tone } from '@/design/ui'
import type { Key as TextKey } from '@/i18n/en'
import { ApiError, api, type Finding, type Inspection, type Key, type Report, type SegmentReport, type Witnessing } from '@/lib/api'
import { useI18n } from '@/lib/i18n'

// The parts every screen about a file shares: the way a file comes in, the
// sheet that shows its segments and their seals, the verdict, the choice of a key.

/** What went wrong, in the words of the person, with what makes it right. */
export function useProblem() {
  const { t, maybe } = useI18n()
  return (code: string | null, vars?: Record<string, string | number>) => (code ? (maybe(`error.${code}`, vars) ?? t('error.invalid')) : undefined)
}

/**
 * The keystore, asked for from wherever an act needs it. The window gives this:
 * it puts the passphrase before the person, over what they were doing, and
 * answers true once the keys are open, false when the person puts it off.
 */
export const KeysGate = createContext<(() => Promise<boolean>) | null>(null)
export const useKeysGate = () => useContext(KeysGate)

const codeOf = (err: unknown) => (err instanceof ApiError ? err.code : 'invalid')

/**
 * One act at a time: busy while it runs, the code of what went wrong after.
 * An act the application refuses because the keystore is locked is not a
 * failure to read about: the passphrase is asked for in place, and the act
 * goes on once the keys are open. Put off, it leaves things as they were.
 */
export function useAct({ gated = true }: { gated?: boolean } = {}) {
  const gate = useKeysGate()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  async function run<T>(act: () => Promise<T>): Promise<T | undefined> {
    setBusy(true)
    setError(null)
    try {
      return await act()
    } catch (err) {
      if (!gated || !gate || codeOf(err) !== 'locked') {
        setError(codeOf(err))
        return undefined
      }
      if (!(await gate())) return undefined
      try {
        return await act()
      } catch (again) {
        setError(codeOf(again))
        return undefined
      }
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, run, setError }
}

/** The head of a section of the window. */
export function Head({ title, lead, children }: { title: string; lead?: string; children?: ReactNode }) {
  return (
    <header className="mb-8 flex flex-wrap items-end justify-between gap-x-6 gap-y-4">
      <div className="min-w-0">
        <h1 className="text-[2rem]">{title}</h1>
        {lead && <p className="mt-2 max-w-xl text-ink-2">{lead}</p>}
      </div>
      {children && <div className="flex flex-wrap gap-2">{children}</div>}
    </header>
  )
}

/** Where a file comes in: dropped on the window, or chosen with the dialog of the system. */
export function DropZone({ onFile, native }: { onFile: (file: Inspection) => void; native: boolean }) {
  const { t } = useI18n()
  const problem = useProblem()
  const input = useRef<HTMLInputElement>(null)
  const [over, setOver] = useState(false)
  const { busy, error, run } = useAct()

  const take = (file: File | undefined) => file && void run(() => api.open(file)).then((in_) => in_ && onFile(in_))
  const choose = () => {
    if (!native) return input.current?.click()
    void run(() => api.pick()).then((got) => got && !('cancelled' in got) && onFile(got))
  }
  const drop = (e: DragEvent) => {
    e.preventDefault()
    // this place takes the file: the window, which takes what is dropped anywhere else, is not asked too
    e.stopPropagation()
    setOver(false)
    take(e.dataTransfer.files[0])
  }
  return (
    <div
      onDragOver={(e) => {
        e.preventDefault()
        setOver(true)
      }}
      onDragLeave={() => setOver(false)}
      onDrop={drop}
      className={cx('grid place-items-center rounded-(--radius-card) border border-dashed px-8 py-16 text-center transition-colors duration-200', over ? 'border-forest bg-forest-pale/50' : 'border-brass/70 bg-white/60')}
    >
      <div>
        <FileUp className={cx('mx-auto size-9 transition-transform duration-300', over ? '-translate-y-1 text-forest' : 'text-brass')} strokeWidth={1.4} aria-hidden="true" />
        <p className="mt-4 font-display text-2xl">{busy ? t('drop.reading') : t('drop.title')}</p>
        <p className="mt-1.5 text-sm text-ink-3">{t('drop.hint')}</p>
        <Button className="mt-6" onClick={choose} busy={busy}>
          {t('drop.choose')}
        </Button>
        <input ref={input} type="file" className="sr-only" tabIndex={-1} aria-hidden="true" onChange={(e) => (take(e.target.files?.[0]), (e.target.value = ''))} />
        {error && (
          <p role="alert" className="mt-4 text-sm text-wax-deep">
            {problem(error)}
          </p>
        )}
      </div>
    </div>
  )
}

/** The wax seal of a sealed segment. `fresh` sets it now, as a hand does. */
function Wax({ fresh }: { fresh?: boolean }) {
  return (
    <span className="relative grid size-12 place-items-center">
      {fresh && <span className="ring absolute inset-0 rounded-full border-2 border-wax" aria-hidden="true" />}
      <span className={cx('grid size-12 place-items-center rounded-full bg-wax shadow-(--shadow-seal)', fresh ? 'stamp' : '-rotate-[8deg]')} style={fresh ? { ['--delay' as string]: '0.25s' } : undefined}>
        <svg viewBox="0 0 64 64" className="size-full" aria-hidden="true">
          <circle cx="32" cy="32" r="27" fill="none" stroke="#fff" strokeOpacity="0.35" />
          <path d={khatamPath(32, 32, 20)} fill="none" stroke="#fff" strokeOpacity="0.92" strokeWidth="2.2" strokeLinejoin="round" />
          <path d={khatamPath(32, 32, 9, Math.PI / 8)} fill="#fff" fillOpacity="0.9" />
        </svg>
      </span>
    </span>
  )
}

const SEALING: Record<SegmentReport['sealing'], { tone: Tone; text: TextKey }> = {
  sealed: { tone: 'ok', text: 'state.sealed' },
  unsealed: { tone: 'pending', text: 'state.unsealed' },
  invalid: { tone: 'alert', text: 'state.invalid' },
  'not-checked': { tone: 'neutral', text: 'state.not-checked' },
}

/** A file as a sheet: its name, then its segments in order, each with its seal or the place where one would be. */
export function FileSheet({ file, fresh, note }: { file: Inspection; fresh?: boolean; note?: ReactNode }) {
  const { t, moment } = useI18n()
  const segments = file.report.segments
  return (
    <div className="card overflow-hidden p-0">
      <div className="flex items-center justify-between gap-3 border-b border-paper-3 bg-paper-2/70 px-5 py-3">
        <span className="mono min-w-0 truncate text-[0.8rem] font-medium text-ink-2">{file.name}</span>
        {note}
      </div>
      {segments.length === 0 ? (
        <p className="px-5 py-6 text-sm text-ink-3">{t('finding.container')}</p>
      ) : (
        <ol className="px-5 py-1">
          {segments.map((s, i) => {
            const state = SEALING[s.sealing]
            const seal = s.seals.find((x) => x.valid)
            const withheld = s.parts.filter((p) => p.state === 'withheld').length
            return (
              <li key={s.sequence} className="relative flex items-center gap-4 py-4">
                <div className="min-w-0 flex-1">
                  <p className="text-xs text-ink-3">{t('file.segment', { n: s.sequence })}</p>
                  <p className="selectable truncate font-semibold">
                    {s.issuer?.name ?? t('file.unreadable')}
                  </p>
                  <p className="text-sm text-ink-3">
                    {moment(s.createdAt)}
                    {withheld > 0 && <span className="ms-3">{t('file.withheld', { count: withheld })}</span>}
                  </p>
                  <p className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-0.5">
                    <Status tone={state.tone}>{t(state.text)}</Status>
                    {seal && <span className="text-sm text-ink-3">{seal.origin?.status === 'trusted' ? t('origin.trusted', { holder: seal.origin.holder?.name ?? '' }) : seal.origin?.status === 'unknown-key' ? t('origin.unknown-key') : t('origin.other')}</span>}
                  </p>
                  {/* when the seal was made: what a directory witnessed, or only what the segment says */}
                  {seal?.time && (
                    <p className={cx('mt-0.5 text-sm', seal.time.status === 'proven' ? 'text-forest' : 'text-ink-3')}>
                      {seal.time.status === 'proven' ? t('time.proven', { directory: seal.time.by?.name ?? '', at: moment(seal.time.at) }) : t('time.declared')}
                    </p>
                  )}
                </div>
                <span className="relative grid size-12 shrink-0 place-items-center">
                  {i < segments.length - 1 && <span className="absolute top-full left-1/2 h-9 w-px border-s border-dashed border-brass" aria-hidden="true" />}
                  {s.sealing === 'sealed' ? (
                    <Wax fresh={fresh && i === segments.length - 1} />
                  ) : s.sealing === 'invalid' ? (
                    <span className="grid size-11 place-items-center rounded-full border border-wax/60 text-wax" aria-hidden="true">
                      <X className="size-5" />
                    </span>
                  ) : (
                    <span className="size-11 rounded-full border border-dashed border-ink/25" aria-hidden="true" />
                  )}
                </span>
              </li>
            )
          })}
        </ol>
      )}
    </div>
  )
}

/** Whom the file is about and who issued its last segment: what a seal set now would speak for. */
export function Whose({ file }: { file: Inspection }) {
  const { t, maybe } = useI18n()
  const row = 'grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-4 py-2.5'
  const format = file.report.format
  return (
    <dl className="divide-y divide-paper-3 border-y border-paper-3 text-[0.95rem]">
      {format && (
        <div className={row}>
          <dt className="text-ink-3">{t('file.format')}</dt>
          <dd className="min-w-0">
            {/* the gap is the row's: the extension keeps its own direction, so a margin of its own would fall on the wrong side in Arabic */}
            <span className="inline-flex items-baseline gap-2">
              <span className="font-medium">{maybe(`format.${format}`) ?? t('format.other')}</span>
              <span className="mono text-xs text-ink-3">.{format}</span>
            </span>
            {/* a format whose rules this tool does not hold: what a seal set here would cover is said */}
            {file.report.content === 'not-checked' && file.canSeal && <span className="mt-1 block text-sm text-ink-3">{t('content.unchecked.seal')}</span>}
          </dd>
        </div>
      )}
      {file.person && (
        <div className={row}>
          <dt className="text-ink-3">{t('file.person')}</dt>
          <dd className="selectable font-medium">
            {file.person}
          </dd>
        </div>
      )}
      {file.issuer && (
        <div className={row}>
          <dt className="text-ink-3">{t('file.issuer')}</dt>
          <dd className="selectable min-w-0">
            <span className="font-medium">
              {file.issuer.name}
            </span>
            {file.issuer.identifiers.map((id) => (
              <span key={id.scheme} className="mono block text-xs text-ink-3">
                {id.scheme} {id.value}
              </span>
            ))}
          </dd>
        </div>
      )}
    </dl>
  )
}

export function verdictOf(report: Report): { key: 'sealed' | 'sealed-only' | 'some' | 'none' | 'invalid' | 'refused'; tone: Tone } {
  // nothing was changed and the chain holds, but a seal is not believed: said apart from a file that does not hold together
  if (!report.valid && report.origin === 'refused' && report.integrity !== 'broken' && report.chain !== 'broken' && report.findings.every((f) => f.level !== 'error' || f.code.startsWith('origin-'))) return { key: 'refused', tone: 'alert' }
  if (!report.valid) return { key: 'invalid', tone: 'alert' }
  // of a format whose rules this tool does not hold, the seals are said to hold and nothing is said of the content
  if (report.sealed === 'all') return { key: report.content === 'not-checked' ? 'sealed-only' : 'sealed', tone: 'ok' }
  return { key: report.sealed === 'some' ? 'some' : 'none', tone: 'pending' }
}

const VERDICT_COLOUR: Record<Tone, string> = { ok: 'text-forest', pending: 'text-honey', alert: 'text-wax-deep', neutral: 'text-ink' }
const SIGN: Record<Tone, LucideIcon> = { ok: Check, pending: Minus, alert: X, neutral: Minus }

/** The verdict: never a bare "valid". One word for the seals, then three answers kept apart, then what was found. */
export function Verdict({ file }: { file: Inspection }) {
  const { t, maybe } = useI18n()
  const { report } = file
  const verdict = verdictOf(report)
  const answers: { title: TextKey; text: TextKey; value: string; tone: Tone }[] = [
    { title: 'answer.integrity', text: 'answer.integrity.text', value: report.integrity, tone: report.integrity === 'intact' ? 'ok' : report.integrity === 'broken' ? 'alert' : 'pending' },
    { title: 'answer.chain', text: 'answer.chain.text', value: report.chain || 'broken', tone: report.chain === 'complete' ? 'ok' : report.chain === 'incomplete' ? 'pending' : 'alert' },
    { title: 'answer.origin', text: 'answer.origin.text', value: report.origin || 'unknown', tone: report.origin === 'known' ? 'ok' : report.origin === 'refused' ? 'alert' : 'pending' },
  ]
  // a key replaced or revoked since: what is said depends on whether the time of the seal is proven or only declared
  const coded = (f: Finding) => {
    if (f.code !== 'origin-note' && f.code !== 'origin-revoked') return f.code
    const seal = report.segments.find((s) => s.sequence === f.segment)?.seals.find((x) => x.valid)
    return `${f.code}.${seal?.time?.status === 'proven' ? 'proven' : 'declared'}`
  }
  const say = (f: Finding) => `${f.segment ? `${t('file.segment', { n: f.segment })}. ` : ''}${maybe(`finding.${coded(f)}`, { path: f.path ?? '' }) ?? f.message}`
  const list = (level: Finding['level'], title: TextKey, tone: string) => {
    const found = report.findings.filter((f) => f.level === level && f.code !== 'content-not-checked')
    return found.length === 0 ? null : (
      <section>
        <h2 className="text-lg">{t(title)}</h2>
        <ul className={cx('selectable mt-3 divide-y divide-paper-3 border-y border-paper-3 text-[0.95rem]', tone)}>
          {found.map((f, i) => (
            <li key={i} className="py-2.5">
              {say(f)}
            </li>
          ))}
        </ul>
      </section>
    )
  }
  return (
    <div className="grid gap-9">
      <div>
        <p className={cx('font-display text-[2.4rem] leading-tight font-semibold', VERDICT_COLOUR[verdict.tone])}>{t(`verdict.${verdict.key}`)}</p>
        <p className="mt-1 text-ink-2">{t(`verdict.${verdict.key}.text`)}</p>
      </div>
      <div className="grid gap-8 sm:grid-cols-3">
        {answers.map((a) => (
          <div key={a.title} className="border-t-2 border-ink pt-4">
            <h2 className="text-xl">{t(a.title)}</h2>
            <p className="mt-1 text-sm text-ink-3">{t(a.text)}</p>
            <Status tone={a.tone} icon={SIGN[a.tone]} className="mt-3 text-base">
              {t(`answer.${a.value}` as TextKey)}
            </Status>
          </div>
        ))}
      </div>
      {report.valid && report.origin !== 'known' && report.sealed !== 'none' && <p className="-mt-4 text-sm text-ink-3">{t(`directory.${file.directory}`)}</p>}
      {report.content === 'not-checked' && (
        <Notice tone="pending" title={t('content.unchecked', { format: report.format ?? '' })}>
          {t('content.unchecked.text')}
        </Notice>
      )}
      {list('error', 'verify.errors', 'text-wax-deep')}
      {list('warning', 'verify.warnings', 'text-ink-2')}
    </div>
  )
}

/**
 * What became of asking the directory to witness a seal. Witnessed: said in a
 * line. Not witnessed: why, what to do, and what it costs the day the key is
 * revoked; the actions that make it right come as children.
 */
export function WitnessNote({ witness, children }: { witness: Witnessing; children?: ReactNode }) {
  const { t, maybe, moment } = useI18n()
  if (witness.status === 'witnessed')
    return (
      <div className="rise">
        <Status tone="ok" icon={Check}>
          {t('time.proven', { directory: witness.directory ?? '', at: moment(witness.at) })}
        </Status>
        <p className="mt-1 text-sm text-ink-3">{t('witness.sent')}</p>
      </div>
    )
  const why = witness.status === 'refused' ? (maybe(`witness.refused.${witness.code}`) ?? t('witness.refused', { code: witness.code ?? '' })) : t(`witness.${witness.status}`)
  return (
    <Notice tone="pending" title={t('witness.title')}>
      {why} {t('witness.cost')}
      {children && <div className="mt-3 flex flex-wrap gap-2">{children}</div>}
    </Notice>
  )
}

/** The choice of the key that seals, with what the app knows of how it stands to the issuer. */
export function KeyChoice({ file, keys, value, onChange }: { file: Inspection; keys: Key[]; value: string; onChange: (kid: string) => void }) {
  const { t } = useI18n()
  const usable = keys.filter((k) => !k.replacedAt)
  return (
    <fieldset>
      <legend className="text-sm font-medium">{t('seal.key')}</legend>
      <div className="mt-2 divide-y divide-paper-3 border-y border-paper-3">
        {usable.map((k) => {
          const fit = file.keys.find((x) => x.kid === k.kid)?.fit ?? 'unknown'
          const chosen = value === k.kid
          return (
            <label key={k.kid} className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 py-3">
              <input type="radio" name="key" checked={chosen} onChange={() => onChange(k.kid)} className="mt-1 size-4 accent-forest" />
              <span className="min-w-0">
                <span className="block font-medium">{k.name || t('key.unnamed')}</span>
                <span className="block truncate text-sm text-ink-3">
                  {k.holder.name || t('key.holder.none')}
                </span>
                {chosen && (
                  <span className={cx('mt-1.5 block text-sm', fit === 'same' ? 'text-forest' : fit === 'other' ? 'text-wax-deep' : 'text-ink-3')}>
                    {fit === 'other' ? t('seal.fit.other', { holder: k.holder.name, issuer: file.issuer?.name ?? '' }) : t(`seal.fit.${fit}`)}
                  </span>
                )}
              </span>
            </label>
          )
        })}
      </div>
    </fieldset>
  )
}

/** Whether a key may seal this file: not when its holder is another company than the issuer the file names. */
export function canSealWith(file: Inspection, kid: string): boolean {
  return kid !== '' && file.keys.find((k) => k.kid === kid)?.fit !== 'other'
}

/** The key the app would choose: the one whose holder is the issuer, else the only one. */
export function bestKey(file: Inspection, keys: Key[]): string {
  const usable = keys.filter((k) => !k.replacedAt)
  return file.keys.find((k) => k.fit === 'same')?.kid ?? (usable.length === 1 ? usable[0].kid : '')
}
