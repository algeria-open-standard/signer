import { Check, Copy, LoaderCircle, X, type LucideIcon } from 'lucide-react'
import { useEffect, useId, useRef, useState, type ComponentProps, type ReactNode } from 'react'

import { useI18n } from '@/lib/i18n'

// The few parts every screen is made of. Only what acts looks like a button;
// a state is a word with its sign, never a pill that could be pressed.

export const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(' ')

type Variant = 'solid' | 'outline' | 'quiet' | 'light' | 'danger'
const VARIANT: Record<Variant, string> = {
  solid: 'bg-forest text-paper hover:bg-forest-deep shadow-[inset_0_1px_0_rgb(255_255_255/0.14)]',
  outline: 'border border-ink/20 bg-white/70 text-ink hover:border-ink/45 hover:bg-white',
  quiet: 'text-ink hover:bg-ink/[0.06]',
  light: 'bg-paper text-forest-deep hover:bg-white',
  danger: 'bg-wax text-white hover:bg-wax-deep',
}
const SIZE = { small: 'h-9 px-3.5 text-sm gap-1.5', medium: 'h-11 px-5 text-[0.95rem] gap-2', large: 'h-13 px-7 text-base gap-2.5' }
const BASE = 'inline-flex shrink-0 items-center justify-center rounded-[0.55rem] font-medium whitespace-nowrap transition-[background-color,border-color,transform] duration-200 active:scale-[0.98] disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-[1.1em] [&_svg]:shrink-0'

interface Look {
  variant?: Variant
  size?: keyof typeof SIZE
  className?: string
}

export function Button({ variant = 'solid', size = 'medium', busy, className, children, ...rest }: Look & { busy?: boolean } & ComponentProps<'button'>) {
  return (
    <button type="button" {...rest} disabled={rest.disabled || busy} className={cx(BASE, VARIANT[variant], SIZE[size], className)}>
      {busy && <LoaderCircle className="animate-spin" aria-hidden="true" />}
      {children}
    </button>
  )
}

// ---- forms -------------------------------------------------------------------------------

const INPUT = 'w-full rounded-xl border border-ink/15 bg-white px-3.5 text-[0.95rem] text-ink shadow-[inset_0_1px_2px_rgb(14_31_23/0.04)] transition-[border-color,box-shadow] placeholder:text-ink-3/70 hover:border-ink/30 focus:border-forest focus:outline-none focus:ring-4 focus:ring-forest/12 aria-[invalid=true]:border-wax aria-[invalid=true]:ring-wax/10 disabled:bg-paper-2 disabled:text-ink-3'

/** A field: its label always visible, what to write under it, and what is wrong when something is. */
export function Field({ label, hint, error, optional, children }: { label: string; hint?: string; error?: string; optional?: boolean; children: (props: { id: string; 'aria-describedby'?: string; 'aria-invalid'?: boolean }) => ReactNode }) {
  const id = useId()
  const { t } = useI18n()
  const about = error ? `${id}-e` : hint ? `${id}-h` : undefined
  return (
    <div className="grid content-start gap-1.5">
      <label htmlFor={id} className="flex items-baseline justify-between gap-3 text-sm font-medium text-ink">
        {label}
        {optional && <span className="text-xs font-normal text-ink-3">{t('form.optional')}</span>}
      </label>
      {children({ id, 'aria-describedby': about, 'aria-invalid': error ? true : undefined })}
      {error ? (
        <p id={`${id}-e`} role="alert" className="text-sm text-wax-deep">
          {error}
        </p>
      ) : hint ? (
        <p id={`${id}-h`} className="text-sm text-ink-3">
          {hint}
        </p>
      ) : null}
    </div>
  )
}

export function Input({ className, ...rest }: ComponentProps<'input'>) {
  return <input {...rest} className={cx(INPUT, 'h-11', className)} />
}
export function TextArea({ className, ...rest }: ComponentProps<'textarea'>) {
  return <textarea {...rest} className={cx(INPUT, 'min-h-28 py-2.5 leading-relaxed', className)} />
}
export function Select({ className, children, ...rest }: ComponentProps<'select'>) {
  return (
    <select {...rest} className={cx(INPUT, 'h-11 appearance-none bg-[length:1rem] bg-[position:right_0.9rem_center] bg-no-repeat pe-10 rtl:bg-[position:left_0.9rem_center]', className)} style={{ backgroundImage: `url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='none' stroke='%233b4a42' stroke-width='1.6'%3E%3Cpath d='M4 6l4 4 4-4'/%3E%3C/svg%3E")` }}>
      {children}
    </select>
  )
}

// ---- states and notices ------------------------------------------------------------------

export type Tone = 'ok' | 'pending' | 'alert' | 'neutral'
const TONE: Record<Tone, string> = { ok: 'text-forest', pending: 'text-honey', alert: 'text-wax-deep', neutral: 'text-ink-3' }

/** A state: a sign and a word. It does nothing when pressed, and does not look as if it did. */
export function Status({ tone = 'neutral', icon: Icon, children, className }: { tone?: Tone; icon?: LucideIcon; children: ReactNode; className?: string }) {
  return (
    <span className={cx('inline-flex items-center gap-1.5 text-sm font-medium', TONE[tone], className)}>
      {Icon && <Icon className="size-4 shrink-0" aria-hidden="true" />}
      {children}
    </span>
  )
}

const NOTICE: Record<Tone, string> = {
  ok: 'border-forest/25 bg-forest-pale/60 text-forest-deep',
  pending: 'border-honey/25 bg-honey-pale text-[#6b4700]',
  alert: 'border-wax/25 bg-wax-pale text-wax-deep',
  neutral: 'border-ink/10 bg-paper-2 text-ink-2',
}

/** A notice: what happened, and what makes it right. Never a bare warning. */
export function Notice({ tone = 'neutral', icon: Icon, title, children, className }: { tone?: Tone; icon?: LucideIcon; title?: string; children?: ReactNode; className?: string }) {
  return (
    <div role={tone === 'alert' ? 'alert' : 'status'} className={cx('flex gap-3 rounded-2xl border px-4 py-3.5 text-[0.95rem]', NOTICE[tone], className)}>
      {Icon && <Icon className="mt-0.5 size-5 shrink-0" aria-hidden="true" />}
      <div className="min-w-0">
        {title && <p className="font-semibold">{title}</p>}
        {children && <div className={cx('text-pretty', title && 'mt-0.5 opacity-90')}>{children}</div>}
      </div>
    </div>
  )
}

/** Something to copy as it is: a key, a command, a challenge. */
export function CopyBox({ label, text, wrap = false, dark = false }: { label?: string; text: string; wrap?: boolean; dark?: boolean }) {
  const { t } = useI18n()
  const [done, setDone] = useState(false)
  useEffect(() => {
    if (!done) return
    const timer = window.setTimeout(() => setDone(false), 1600)
    return () => window.clearTimeout(timer)
  }, [done])
  return (
    <div className="min-w-0">
      {label && <p className="mb-1.5 text-sm font-medium text-ink-2">{label}</p>}
      <div className={cx('flex items-start gap-2 rounded-xl border p-1.5 ps-3.5', dark ? 'border-white/10 bg-night text-paper' : 'border-ink/12 bg-paper-2')}>
        <code className={cx('min-w-0 flex-1 py-1.5 text-[0.8rem] leading-relaxed', wrap ? 'break-all whitespace-pre-wrap' : 'overflow-x-auto whitespace-nowrap')}>{text}</code>
        <button
          type="button"
          onClick={() => void navigator.clipboard?.writeText(text).then(() => setDone(true))}
          className={cx('inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg px-2.5 text-xs font-medium transition-colors', dark ? 'bg-white/10 hover:bg-white/20' : 'bg-white ring-1 ring-ink/10 hover:ring-ink/30')}
        >
          {done ? <Check className="size-3.5 text-forest-bright" aria-hidden="true" /> : <Copy className="size-3.5" aria-hidden="true" />}
          <span role="status">{t(done ? 'action.copied' : 'action.copy')}</span>
        </button>
      </div>
    </div>
  )
}

/** A window over the page, for one decision. It is the browser's own dialog: Escape closes it, focus stays inside. */
export function Dialog({ open, onClose, title, children, wide }: { open: boolean; onClose: () => void; title: string; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null)
  const { t } = useI18n()
  useEffect(() => {
    const dialog = ref.current
    if (!dialog) return
    if (open && !dialog.open) dialog.showModal()
    if (!open && dialog.open) dialog.close()
  }, [open])
  return (
    <dialog
      ref={ref}
      onClose={onClose}
      onClick={(e) => e.target === ref.current && onClose()}
      className={cx('m-auto w-[min(100%-1.5rem,var(--w))] rounded-3xl border border-paper-3 bg-paper p-0 text-ink shadow-2xl backdrop:bg-night/55 backdrop:backdrop-blur-[2px] open:animate-[rise_0.3s_var(--ease-settle)]')}
      style={{ ['--w' as string]: wide ? '44rem' : '32rem' }}
    >
      {open && (
        <div className="grid max-h-[90svh] grid-rows-[auto_minmax(0,1fr)]">
          <header className="flex items-start justify-between gap-4 border-b border-paper-3 px-6 py-5">
            <h2 className="text-xl">{title}</h2>
            <button type="button" onClick={onClose} aria-label={t('action.close')} className="-m-1.5 rounded-full p-1.5 text-ink-3 hover:bg-ink/[0.06] hover:text-ink">
              <X className="size-5" aria-hidden="true" />
            </button>
          </header>
          <div className="overflow-y-auto px-6 py-5">{children}</div>
        </div>
      )}
    </dialog>
  )
}

/** The head of a part of a page: its title, and a sentence under it. */
export function Heading({ title, text, center, light }: { title: string; text?: string; center?: boolean; light?: boolean }) {
  return (
    <div className={cx('max-w-3xl', center && 'mx-auto text-center')}>
      <h2 className={cx('text-[clamp(1.9rem,4vw,3rem)]', light && 'text-paper')}>{title}</h2>
      {text && <p className={cx('mt-4 text-lg', light ? 'text-paper/75' : 'text-ink-2')}>{text}</p>}
    </div>
  )
}
