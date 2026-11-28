import { Check, Minus } from 'lucide-react'

import { Notice, Status, cx, type Tone } from '@/design/ui'
import type { Key as TextKey } from '@/i18n/en'
import type { HrContent, HrSegment, PayLine, Payslip, Report, SegmentReport } from '@/lib/api'
import { useI18n } from '@/lib/i18n'

// The payslips of an employee file, laid out as a payslip is read: the month,
// the lines with what is earned and what is deducted kept apart, the totals,
// the net. They are shown under the verdict of the file and never without what
// the seal of their segment is worth: figures of an unsealed file prove nothing.

/** A decimal as written, its thousands set apart so that it reads; nothing is rounded or recomputed. */
export function figure(value: string | undefined): string {
  if (!value) return ''
  const m = /^(-?)(\d+)(\.\d+)?$/.exec(value)
  if (!m) return value
  return `${m[1]}${m[2].replace(/\B(?=(\d{3})+(?!\d))/g, ' ')}${m[3] ?? ''}`
}

/** A month YYYY-MM in the words of the reader; what is not a month is shown as written. */
export function useMonthName() {
  const { lang } = useI18n()
  const form = new Intl.DateTimeFormat(lang === 'ar' ? 'ar-DZ' : 'en-GB', { month: 'long', year: 'numeric', timeZone: 'UTC' })
  return (month: string) => (/^\d{4}-(0[1-9]|1[0-2])$/.test(month) ? form.format(new Date(`${month}-01T00:00:00Z`)) : month)
}

/** A figure: always left to right, digits aligned, whatever the language of the page. */
function Fig({ value, className }: { value?: string; className?: string }) {
  return (
    <span dir="ltr" className={cx('mono selectable tabular-nums', className)}>
      {figure(value)}
    </span>
  )
}

const MAIN = ['earning', 'deduction']
const TOTALS: [keyof Payslip['totals'], TextKey][] = [
  ['gross', 'pay.total.gross'],
  ['contributoryBase', 'pay.total.contributoryBase'],
  ['employeeContributions', 'pay.total.employeeContributions'],
  ['taxableBase', 'pay.total.taxableBase'],
  ['incomeTax', 'pay.total.incomeTax'],
  ['employerContributions', 'pay.total.employerContributions'],
]

/** The label of a line: as printed on the payslip, and beside it what the vocabulary of the standard calls its code. */
function LineLabel({ line }: { line: PayLine }) {
  const { lang, t } = useI18n()
  const known = line.codeLabel?.[lang] ?? line.codeLabel?.en
  const detail = [line.base && `${t('pay.base')} ${figure(line.base)}`, line.rate && `${t('pay.rate')} ${line.rate} %`, line.quantity && `${t('pay.quantity')} ${line.quantity}`].filter(Boolean)
  return (
    <>
      <span className="selectable block font-medium">
        <bdi>{line.label || known || line.code}</bdi>
      </span>
      {known && known !== line.label && <span className="block text-xs text-ink-3">{known}</span>}
      {/* on a narrow page the base, the rate and the quantity come under the label */}
      {detail.length > 0 && (
        <span className="mt-0.5 block text-xs text-ink-3 sm:hidden print:hidden" dir="ltr">
          {detail.join('  ')}
        </span>
      )}
    </>
  )
}

function Sheet({ slip, employer }: { slip: Payslip; employer: string }) {
  const { t, date } = useI18n()
  const monthName = useMonthName()
  const main = slip.lines.filter((l) => MAIN.includes(l.kind))
  const others = (['employer-charge', 'information'] as const).map((kind) => [kind, slip.lines.filter((l) => l.kind === kind)] as const).filter(([, lines]) => lines.length > 0)
  const unknown = slip.lines.filter((l) => !MAIN.includes(l.kind) && l.kind !== 'employer-charge' && l.kind !== 'information')
  const th = 'pb-2 text-xs font-medium text-ink-3'
  const num = 'py-2.5 ps-4 text-end align-top whitespace-nowrap'
  const facts = [slip.paidOn && `${t('pay.paidOn')} ${date(slip.paidOn)}`, slip.daysWorked !== undefined && `${t('pay.days')} ${slip.daysWorked}`, slip.hoursWorked !== undefined && `${t('pay.hours')} ${slip.hoursWorked}`].filter(Boolean)
  return (
    <article className="payslip card overflow-hidden p-0" data-month={slip.month}>
      <header className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1 border-b border-paper-3 bg-paper-2/70 px-5 py-3.5">
        <div className="min-w-0">
          <h3 className="text-xl">{monthName(slip.month)}</h3>
          <p className="selectable truncate text-sm text-ink-3">{employer}</p>
        </div>
        <div className="text-sm text-ink-3 sm:text-end">
          {facts.length > 0 && <p>{facts.join(' , ')}</p>}
          <p>{t('pay.currency', { currency: slip.currency })}</p>
        </div>
      </header>
      <div className="px-5 pt-4 pb-5">
        <table className="w-full border-collapse text-[0.92rem]">
          <thead>
            <tr className="border-b border-ink">
              <th scope="col" className={cx(th, 'text-start')}>
                {t('pay.element')}
              </th>
              <th scope="col" className={cx(th, 'hidden ps-4 text-end sm:table-cell print:table-cell')}>
                {t('pay.base')}
              </th>
              <th scope="col" className={cx(th, 'hidden ps-4 text-end sm:table-cell print:table-cell')}>
                {t('pay.rate')}
              </th>
              <th scope="col" className={cx(th, 'hidden ps-4 text-end sm:table-cell print:table-cell')}>
                {t('pay.quantity')}
              </th>
              <th scope="col" className={cx(th, 'ps-4 text-end')}>
                {t('pay.earnings')}
              </th>
              <th scope="col" className={cx(th, 'ps-4 text-end')}>
                {t('pay.deductions')}
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-paper-3">
            {[...main, ...unknown].map((line, i) => (
              <tr key={i}>
                <th scope="row" className="py-2.5 text-start align-top font-normal">
                  <LineLabel line={line} />
                </th>
                <td className={cx(num, 'hidden text-ink-2 sm:table-cell print:table-cell')}>
                  <Fig value={line.base} />
                </td>
                <td className={cx(num, 'hidden text-ink-2 sm:table-cell print:table-cell')}>{line.rate && <Fig value={`${line.rate} %`} />}</td>
                <td className={cx(num, 'hidden text-ink-2 sm:table-cell print:table-cell')}>
                  <Fig value={line.quantity} />
                </td>
                <td className={num}>{line.kind !== 'deduction' && <Fig value={line.amount} />}</td>
                <td className={num}>{line.kind === 'deduction' && <Fig value={line.amount} />}</td>
              </tr>
            ))}
          </tbody>
        </table>

        {others.map(([kind, lines]) => (
          <table key={kind} className="mt-5 w-full border-collapse text-[0.92rem]">
            <thead>
              <tr className="border-b border-paper-3">
                <th scope="col" className={cx(th, 'text-start')}>
                  {t(`pay.kind.${kind}`)}
                </th>
                <th scope="col" className={cx(th, 'ps-4 text-end')}>
                  {t('pay.amount')}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-paper-3">
              {lines.map((line, i) => (
                <tr key={i}>
                  <th scope="row" className="py-2.5 text-start align-top font-normal">
                    <LineLabel line={line} />
                  </th>
                  <td className={cx(num, 'text-ink-2')}>
                    <Fig value={line.amount} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}

        <dl className="mt-5 grid gap-x-10 border-t border-ink pt-3 text-[0.92rem] sm:grid-cols-2 print:grid-cols-2">
          {TOTALS.filter(([name]) => slip.totals[name]).map(([name, label]) => (
            <div key={name} className="flex items-baseline justify-between gap-4 border-b border-paper-3 py-2">
              <dt className="text-ink-2">{t(label)}</dt>
              <dd>
                <Fig value={slip.totals[name]} />
              </dd>
            </div>
          ))}
        </dl>
        {slip.totals.net && (
          <p className="mt-4 flex items-baseline justify-between gap-4">
            <span className="font-display text-lg font-semibold">{t('pay.total.net')}</span>
            <span className="text-end">
              <Fig value={slip.totals.net} className="text-xl font-medium" />
              <span className="ms-2 text-sm text-ink-3">{slip.currency}</span>
            </span>
          </p>
        )}
      </div>
    </article>
  )
}

/** What the seal of a segment is worth, said right beside its figures. */
function Worth({ segment, report }: { segment: SegmentReport | undefined; report: Report }) {
  const { t, moment } = useI18n()
  const seal = segment?.seals.find((x) => x.valid)
  const refusedHere = report.findings.some((f) => f.level === 'error' && f.segment === segment?.sequence && f.code.startsWith('origin-'))
  // the file does not hold together, or this seal is not believed, or there is none: the figures prove nothing
  let state: { tone: Tone; key: 'invalid' | 'refused' | 'seal-invalid' | 'unsealed' | 'sealed-unknown' | 'sealed' }
  if (refusedHere) state = { tone: 'alert', key: 'refused' }
  else if (!report.valid) state = { tone: 'alert', key: 'invalid' }
  else if (!segment || segment.sealing === 'invalid') state = { tone: 'alert', key: 'seal-invalid' }
  else if (segment.sealing !== 'sealed') state = { tone: 'pending', key: 'unsealed' }
  else if (seal?.origin?.status !== 'trusted') state = { tone: 'pending', key: 'sealed-unknown' }
  else state = { tone: 'ok', key: 'sealed' }
  if (state.key !== 'sealed')
    return (
      <Notice tone={state.tone} title={t(`pay.worth.${state.key}`)} className="worth">
        {t(`pay.worth.${state.key}.text`)}
      </Notice>
    )
  return (
    <p className="worth flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
      <Status tone="ok" icon={Check}>
        {t('pay.worth.sealed', { holder: seal?.origin?.holder?.name ?? '' })}
      </Status>
      {seal?.time && <span className={seal.time.status === 'proven' ? 'text-forest' : 'text-ink-3'}>{seal.time.status === 'proven' ? t('time.proven', { directory: seal.time.by?.name ?? '', at: moment(seal.time.at) }) : t('time.declared')}</span>}
    </p>
  )
}

const PART_TYPE: Record<string, TextKey> = {
  'hr.identity': 'part.hr.identity',
  'hr.employment': 'part.hr.employment',
  'hr.payroll': 'part.hr.payroll',
  'hr.leave': 'part.hr.leave',
  'hr.documents': 'part.hr.documents',
  file: 'part.file',
}
/** A kind of part in words. */
export function usePartName() {
  const { t } = useI18n()
  return (type: string) => (PART_TYPE[type] ? t(PART_TYPE[type]) : type)
}

function SegmentPay({ segment, report }: { segment: HrSegment; report: Report }) {
  const { t } = useI18n()
  const monthName = useMonthName()
  const partName = usePartName()
  const withheld = segment.parts.filter((p) => !p.there)
  const months = [...new Set(segment.payslips.map((s) => s.month))]
  if (segment.payslips.length === 0 && withheld.length === 0) return null
  return (
    <section className="pay-segment grid gap-5" data-segment={segment.sequence}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1 border-t-2 border-ink pt-4">
        <h3 className="text-xl">
          <span className="selectable">{segment.employer}</span>
        </h3>
        <p className="text-sm text-ink-3">{t('file.segment', { n: segment.sequence })}</p>
      </div>
      <Worth segment={report.segments.find((s) => s.sequence === segment.sequence)} report={report} />
      {months.length > 0 ? (
        <p className="text-[0.95rem] text-ink-2">
          {t('pay.months')} <span className="font-medium text-ink">{months.map(monthName).join(t('pay.and'))}</span>
        </p>
      ) : (
        <p className="text-[0.95rem] text-ink-2">{t('pay.none')}</p>
      )}
      {segment.payslips.map((slip, i) => (
        <Sheet key={`${slip.part}-${slip.month}-${i}`} slip={slip} employer={segment.employer} />
      ))}
      {withheld.length > 0 && (
        <div className="withheld">
          <p className="flex items-center gap-2 text-[0.95rem] font-medium">
            <Minus className="size-4 text-ink-3" aria-hidden="true" />
            {t('pay.withheld', { count: withheld.length })}
          </p>
          <ul className="mt-2 divide-y divide-paper-3 border-y border-paper-3 text-sm">
            {withheld.map((p) => (
              <li key={p.path} className="flex flex-wrap items-baseline justify-between gap-x-6 py-2">
                <span className="mono selectable text-ink-2">{p.path}</span>
                <span className="text-ink-3">{partName(p.type)}</span>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-sm text-ink-3">{t('pay.withheld.text')}</p>
        </div>
      )}
    </section>
  )
}

/** The payslips of a file, under its verdict: segment by segment, month by month, then what the holder withheld. */
export function Payslips({ hr, report }: { hr: HrContent; report: Report }) {
  const { t } = useI18n()
  const shown = hr.segments.filter((s) => s.payslips.length > 0 || s.parts.some((p) => !p.there))
  if (shown.length === 0) return null
  return (
    <section className="payslips mt-12 grid gap-9" aria-labelledby="payslips-title">
      <div>
        <h2 id="payslips-title" className="text-2xl">
          {t('pay.title')}
        </h2>
        <p className="mt-1.5 max-w-2xl text-ink-2">{t('pay.lead')}</p>
      </div>
      {shown.map((s) => (
        <SegmentPay key={s.sequence} segment={s} report={report} />
      ))}
    </section>
  )
}
