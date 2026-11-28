import { Check } from 'lucide-react'
import { useMemo, useState } from 'react'

import { Button, Notice, Status } from '@/design/ui'
import { api, type Drop, type HrPart, type HrSegment, type Inspection } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { DropZone, FileSheet, Head, Whose, useAct, useProblem, verdictOf } from '@/parts/file'
import { Payslips, useMonthName, usePartName } from '@/parts/payslips'
import { useSave } from '@/screens/files'

// A copy to share (the format .hr, section 10). The holder of a file may give
// it without some of its parts: the seals stay valid, no key is needed, and
// the employer is not involved. The person ticks what the copy keeps; the rest
// is withheld; the copy is read again before it is saved. The file that was
// opened is never changed.

const id = (sequence: number, path: string) => `${sequence}|${path}`
/** The kinds of attached documents that speak of salary: one of them may give away months that are withheld beside it. */
const SPEAKS_OF_PAY = ['salary-statement', 'payslip']

/** Every part of a file that is there. */
const all = (file: Inspection | null) => new Set((file?.hr?.segments ?? []).flatMap((s) => s.parts.filter((p) => p.there).map((p) => id(s.sequence, p.path))))

/** The segment of the most recent employer whose payslips are there, and its months in order. */
function latestPay(segments: HrSegment[]): { segment: HrSegment; months: string[] } | null {
  for (let i = segments.length - 1; i >= 0; i--) {
    const months = [...new Set(segments[i].parts.filter((p) => p.there && p.type === 'hr.payroll').flatMap((p) => p.months ?? []))].sort()
    if (months.length > 0) return { segment: segments[i], months }
  }
  return null
}

export function ShareScreen({ native, onVerify }: { native: boolean; onVerify: (file: Inspection) => void }) {
  const { t, lang } = useI18n()
  const problem = useProblem()
  const monthName = useMonthName()
  const partName = usePartName()
  const [file, setFile] = useState<Inspection | null>(null)
  const [kept, setKept] = useState<Set<string>>(new Set())
  const [copy, setCopy] = useState<Inspection | null>(null)
  // a quick choice that a part written by year stands in the way of: the part, and the months it holds together
  const [uncut, setUncut] = useState<{ path: string; months: string[] } | null>(null)
  const sharing = useAct()
  const saving = useSave(native)

  const segments = useMemo(() => file?.hr?.segments ?? [], [file])
  const there = useMemo(() => segments.flatMap((s) => s.parts.filter((p) => p.there).map((p) => ({ s, p }))), [segments])

  const take = (next: Inspection | null) => {
    if (file) void api.close(file.id).catch(() => {})
    if (copy) void api.close(copy.id).catch(() => {})
    setFile(next)
    setCopy(null)
    setUncut(null)
    saving.reset()
    sharing.setError(null)
    // the whole file to begin with: the person takes away what they do not give
    setKept(all(next))
  }
  const keepAll = () => {
    setUncut(null)
    setKept(all(file))
  }
  const toggle = (key: string) => {
    setUncut(null)
    setKept((was) => {
      const next = new Set(was)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }
  const latest = latestPay(segments)

  /** The last months of the most recent employer: its identity, its employment, those payslips and what is attached; of the earlier employers, the identity alone. */
  const lastMonths = (count: number) => {
    if (!latest) return
    const wanted = new Set(latest.months.slice(-count))
    const next = new Set<string>()
    for (const { s, p } of there) {
      const key = id(s.sequence, p.path)
      if (p.type === 'hr.identity') next.add(key)
      if (s.sequence !== latest.segment.sequence) continue
      if (p.type === 'hr.employment' || p.type === 'hr.documents' || p.type === 'file') next.add(key)
      if (p.type === 'hr.payroll') {
        const held = p.months ?? []
        const inside = held.filter((m) => wanted.has(m))
        // a part given whole: kept when every month it holds is asked for, and said when it mixes them
        if (inside.length === held.length && held.length > 0) next.add(key)
        else if (inside.length > 0) return setUncut({ path: p.path, months: held })
      }
    }
    setUncut(null)
    setKept(next)
  }

  const drop: Drop[] = there.filter(({ s, p }) => !kept.has(id(s.sequence, p.path))).map(({ s, p }) => ({ sequence: s.sequence, path: p.path }))
  const prepare = () =>
    file &&
    void sharing.run(() => api.share(file.id, drop)).then((out) => {
      if (!out) return
      saving.reset()
      setCopy(out)
    })
  const again = () => {
    if (copy) void api.close(copy.id).catch(() => {})
    setCopy(null)
    saving.reset()
  }

  if (!file)
    return (
      <div className="enter">
        <Head title={t('share.title')} lead={t('share.lead')} />
        <DropZone onFile={take} native={native} />
        <p className="mt-5 max-w-2xl text-sm text-ink-3">{t('share.nokey')}</p>
      </div>
    )

  const another = (
    <Button variant="outline" onClick={() => take(null)}>
      {t('share.another')}
    </Button>
  )

  // only an employee file that holds together has a copy to share here
  if (!file.hr || segments.length === 0 || !file.report.valid)
    return (
      <div className="enter">
        <Head title={t('share.title')}>{another}</Head>
        <div className="grid max-w-2xl gap-5">
          <Notice tone={file.hr ? 'alert' : 'pending'} title={t(file.hr ? 'share.invalid' : 'share.nothr')}>
            {t(file.hr ? 'share.invalid.fix' : 'share.nothr.fix')}
          </Notice>
          <div>
            <Button onClick={() => onVerify(file)}>{t('share.verify')}</Button>
          </div>
        </div>
      </div>
    )

  // ---- the copy, read again ---------------------------------------------------------------
  if (copy) {
    const verdict = verdictOf(copy.report)
    return (
      <div className="enter">
        <Head title={t('share.title')}>{another}</Head>
        <div className="grid items-start gap-9 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <FileSheet file={copy} note={<Status tone={verdict.tone}>{t(`verdict.${verdict.key}`)}</Status>} />
          <div className="grid gap-5">
            <div>
              <Status tone="ok" icon={Check} className="rise text-base">
                {t('share.done')}
              </Status>
              <p className="mt-2 text-ink-2">{t('share.done.text', { verdict: t(`verdict.${verdict.key}`) })}</p>
            </div>
            <Whose file={copy} />
            <ul className="divide-y divide-paper-3 border-y border-paper-3 text-sm text-ink-2">
              <li className="py-2.5">{t('share.conclude.1')}</li>
              <li className="py-2.5">{t('share.conclude.2')}</li>
              <li className="py-2.5">{t('share.conclude.3')}</li>
            </ul>
            <div className="flex flex-wrap items-center gap-3">
              <Button onClick={() => saving.save(copy)} busy={saving.busy}>
                {t('share.save')}
              </Button>
              <Button variant="outline" onClick={again}>
                {t('share.change')}
              </Button>
              {saving.saved && (
                <Status tone="ok" icon={Check}>
                  {t('action.saved')}
                </Status>
              )}
            </div>
            {saving.error && <Notice tone="alert">{problem(saving.error)}</Notice>}
          </div>
        </div>
        {copy.hr && <Payslips hr={copy.hr} report={copy.report} />}
      </div>
    )
  }

  // ---- the choice ---------------------------------------------------------------------------
  const keptOf = (s: HrSegment) => s.parts.filter((p) => p.there && kept.has(id(s.sequence, p.path)))
  // an attached document that speaks of salary, kept while payslips of its segment are withheld
  const telling = segments.flatMap((s) => {
    const hides = s.parts.some((p) => p.type === 'hr.payroll' && !(p.there && kept.has(id(s.sequence, p.path))))
    return hides ? keptOf(s).filter((p) => p.type === 'file' && (!p.document || SPEAKS_OF_PAY.includes(p.document.kind))) : []
  })
  // a part in JSON that is withheld without a salt: whoever guesses exactly what it says can confirm the guess (AOS Core, 3.4)
  const unsalted = there.filter(({ s, p }) => p.type !== 'file' && !p.salted && !kept.has(id(s.sequence, p.path))).length
  const nothing = there.length - drop.length === 0
  const tick = (s: HrSegment, p: HrPart, label: string, hint?: string) => {
    const key = id(s.sequence, p.path)
    return (
      <label key={key} className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 py-2.5">
        <input type="checkbox" checked={kept.has(key)} onChange={() => toggle(key)} className="mt-1 size-4 accent-forest" data-part={key} />
        <span className="min-w-0">
          <span className="block font-medium">
            <bdi>{label}</bdi>
          </span>
          {hint && <span className="block text-sm text-ink-3">{hint}</span>}
        </span>
      </label>
    )
  }
  return (
    <div className="enter">
      <Head title={t('share.title')} lead={t('share.choose.lead')}>
        {another}
      </Head>
      <div className="grid items-start gap-10 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,0.8fr)]">
        <div className="grid gap-8">
          {latest && (
            <div>
              <p className="text-sm font-medium">{t('share.quick', { employer: latest.segment.employer })}</p>
              <div className="mt-2.5 flex flex-wrap gap-2">
                {([3, 6, 12] as const)
                  .filter((n) => n <= latest.months.length)
                  .map((n) => (
                    <Button key={n} size="small" variant="outline" onClick={() => lastMonths(n)}>
                      {t(`share.quick.last.${n}`)}
                    </Button>
                  ))}
                <Button size="small" variant="quiet" onClick={keepAll}>
                  {t('share.quick.all')}
                </Button>
              </div>
              {uncut && (
                <Notice tone="pending" title={t('share.uncut')} className="mt-4">
                  {t('share.uncut.text', { path: uncut.path, months: uncut.months.map(monthName).join(t('pay.and')) })}
                </Notice>
              )}
            </div>
          )}
          {segments.map((s) => {
            const here = s.parts.filter((p) => p.there)
            const gone = s.parts.filter((p) => !p.there)
            const group = (types: string[]) => here.filter((p) => types.includes(p.type))
            const some = keptOf(s)
            const noIdentity = some.length > 0 && here.some((p) => p.type === 'hr.identity') && !some.some((p) => p.type === 'hr.identity')
            const noEmployment = some.some((p) => p.type === 'hr.payroll') && here.some((p) => p.type === 'hr.employment') && !some.some((p) => p.type === 'hr.employment')
            return (
              <section key={s.sequence} className="border-t-2 border-ink pt-4" data-segment={s.sequence}>
                <div className="flex flex-wrap items-baseline justify-between gap-x-6">
                  <h2 className="selectable text-xl">{s.employer}</h2>
                  <p className="text-sm text-ink-3">
                    {t('file.segment', { n: s.sequence })}
                    {s.inPost && <span className="ms-3">{t('share.inpost')}</span>}
                  </p>
                </div>
                <div className="mt-3 divide-y divide-paper-3 border-y border-paper-3">
                  {group(['hr.identity']).map((p) => tick(s, p, partName(p.type), t('share.hint.identity')))}
                  {group(['hr.employment']).map((p) => tick(s, p, partName(p.type), t('share.hint.employment')))}
                </div>
                {group(['hr.payroll']).length > 0 && (
                  <>
                    <p className="mt-5 text-sm font-medium text-ink-2">{t('share.payslips')}</p>
                    <div className="mt-1.5 grid gap-x-8 border-y border-paper-3 sm:grid-cols-2">
                      {group(['hr.payroll']).map((p) => {
                        const months = p.months ?? []
                        // a part by month is one month; a part by year is given whole, and says which months it holds
                        return months.length === 1 ? tick(s, p, monthName(months[0])) : tick(s, p, months.length > 0 ? months.map(monthName).join(t('pay.and')) : p.path, months.length > 1 ? t('share.hint.byyear') : undefined)
                      })}
                    </div>
                  </>
                )}
                {group(['hr.leave', 'hr.documents', 'file']).length + here.filter((p) => !['hr.identity', 'hr.employment', 'hr.payroll', 'hr.leave', 'hr.documents', 'file'].includes(p.type)).length > 0 && (
                  <>
                    <p className="mt-5 text-sm font-medium text-ink-2">{t('share.other')}</p>
                    <div className="mt-1.5 divide-y divide-paper-3 border-y border-paper-3">
                      {group(['hr.leave']).map((p) => tick(s, p, partName(p.type)))}
                      {group(['hr.documents']).map((p) => tick(s, p, partName(p.type), t('share.hint.documents')))}
                      {group(['file']).map((p) => tick(s, p, p.document?.title || p.path, p.document ? (p.document.kindLabel?.[lang] ?? p.document.kindLabel?.en ?? p.document.kind) : t('part.file')))}
                      {here.filter((p) => !['hr.identity', 'hr.employment', 'hr.payroll', 'hr.leave', 'hr.documents', 'file'].includes(p.type)).map((p) => tick(s, p, p.path, p.type))}
                    </div>
                  </>
                )}
                {gone.length > 0 && (
                  <p className="mt-3 text-sm text-ink-3">
                    {t('share.gone', { count: gone.length })} <span className="mono">{gone.map((p) => p.path).join('  ')}</span>
                  </p>
                )}
                {noIdentity && <p className="mt-3 text-sm text-honey">{t('share.note.identity')}</p>}
                {noEmployment && <p className="mt-3 text-sm text-honey">{t('share.note.employment')}</p>}
                {some.length === 0 && <p className="mt-3 text-sm text-ink-3">{t('share.note.nothing')}</p>}
              </section>
            )
          })}
        </div>

        <div className="grid gap-5 lg:sticky lg:top-6">
          <FileSheet file={file} note={<Status tone={verdictOf(file.report).tone}>{t(`verdict.${verdictOf(file.report).key}`)}</Status>} />
          <dl className="divide-y divide-paper-3 border-y border-paper-3 text-[0.95rem]">
            <div className="flex items-baseline justify-between gap-4 py-2.5">
              <dt className="text-ink-3">{t('share.count.kept')}</dt>
              <dd className="font-medium" data-count="kept">
                {there.length - drop.length}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-4 py-2.5">
              <dt className="text-ink-3">{t('share.count.withheld')}</dt>
              <dd className="font-medium" data-count="withheld">
                {drop.length}
              </dd>
            </div>
          </dl>
          {telling.length > 0 && (
            <Notice tone="pending" title={t('share.telling')}>
              {t('share.telling.text')}
              <ul className="mt-2 grid gap-1">
                {telling.map((p) => (
                  <li key={p.path} className="font-medium">
                    <bdi>{p.document?.title || p.path}</bdi>
                  </li>
                ))}
              </ul>
            </Notice>
          )}
          <p className="text-sm text-ink-3">{t('share.shows')}</p>
          {unsalted > 0 && (
            <p className="text-sm text-honey" data-note="unsalted">
              {t('share.unsalted', { count: unsalted })}
            </p>
          )}
          {sharing.error && <Notice tone="alert">{problem(sharing.error)}</Notice>}
          <div>
            <Button size="large" onClick={prepare} busy={sharing.busy} disabled={nothing || drop.length === 0}>
              {t('share.submit')}
            </Button>
            {(nothing || drop.length === 0) && <p className="mt-2 text-sm text-ink-3">{t(nothing ? 'share.none.kept' : 'share.none.withheld')}</p>}
          </div>
        </div>
      </div>
    </div>
  )
}
