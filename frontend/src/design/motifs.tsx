import { useId, type CSSProperties } from 'react'

import { useSeen } from './motion'

/*
 * The motifs of the identity, all drawn from one figure: the khatam, the
 * eight-pointed star made of two squares, which tiles the walls of the
 * country from Tlemcen to Constantine. It is the mark of the standard (a
 * seal), the weave behind the pages (the zellige it comes from), the sign
 * before a line of a list and the heart of a rule between two parts.
 * Nothing here is a picture: it is geometry, computed.
 */

/** The outline of a khatam of outer radius r centred on (cx, cy): sixteen points, alternately out and in. */
export function khatamPath(cx: number, cy: number, r: number, turn = 0): string {
  // where two squares cross: r · cos 45° / cos 22.5°
  const inner = r * 0.7654
  const points: string[] = []
  for (let i = 0; i < 16; i++) {
    const angle = (Math.PI / 8) * i + turn
    const radius = i % 2 === 0 ? r : inner
    points.push(`${(cx + radius * Math.sin(angle)).toFixed(2)} ${(cy - radius * Math.cos(angle)).toFixed(2)}`)
  }
  return `M${points.join('L')}Z`
}

/** The mark: a seal. A disc, the khatam cut in it, a point at its heart. With `drawn`, the star is traced when the mark appears. */
export function Seal({ size = 40, tone = 'forest', className, title, drawn }: { size?: number; tone?: 'forest' | 'wax' | 'light'; className?: string; title?: string; drawn?: boolean }) {
  const fill = tone === 'forest' ? 'var(--color-forest)' : tone === 'wax' ? 'var(--color-wax)' : 'var(--color-paper)'
  const ink = tone === 'light' ? 'var(--color-forest)' : 'var(--color-paper)'
  const heart = tone === 'wax' ? 'var(--color-paper)' : 'var(--color-wax)'
  const trace: CSSProperties | undefined = drawn ? { strokeDasharray: 140, ['--length' as string]: 140, animation: 'draw 1.4s var(--ease-settle) 0.2s both' } : undefined
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" className={className} role={title ? 'img' : undefined} aria-hidden={title ? undefined : true} aria-label={title}>
      <circle cx="32" cy="32" r="31" fill={fill} />
      <circle cx="32" cy="32" r="26.5" fill="none" stroke={ink} strokeOpacity="0.45" strokeWidth="1" />
      <path d={khatamPath(32, 32, 21)} fill="none" stroke={ink} strokeWidth="2.4" strokeLinejoin="round" style={trace} />
      <path d={khatamPath(32, 32, 11.5, Math.PI / 8)} fill={ink} fillOpacity="0.16" stroke={ink} strokeWidth="1.2" strokeLinejoin="round" />
      <circle cx="32" cy="32" r="3.4" fill={heart} />
    </svg>
  )
}

/** A khatam on its own. Filled, it must be large enough to read as a star and not as a dot; in outline, it carries a second star within. */
export function Star({ size = 24, className, outline }: { size?: number; className?: string; outline?: boolean }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" className={className} aria-hidden="true">
      {outline ? (
        <>
          <path d={khatamPath(16, 16, 14.5)} fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
          <path d={khatamPath(16, 16, 6.5, Math.PI / 8)} fill="currentColor" />
        </>
      ) : (
        <path d={khatamPath(16, 16, 15)} fill="currentColor" />
      )}
    </svg>
  )
}

/**
 * The weave: stars and crosses, the oldest zellige there is. Stars sit on a
 * square grid and touch by their points; what is left between four of them is
 * a cross. Drawn in hairlines, faded towards the text by a mask, and sliding
 * very slowly by one tile, so that it never jumps.
 */
export function Weave({ className, cell = 96, color = 'var(--color-brass)', opacity = 0.5, fade = 'radial-gradient(ellipse at 70% 40%, black 10%, transparent 72%)', still }: { className?: string; cell?: number; color?: string; opacity?: number; fade?: string; still?: boolean }) {
  const id = useId()
  const half = cell / 2
  const frame: CSSProperties = { maskImage: fade, WebkitMaskImage: fade, opacity, overflow: 'hidden' }
  const slide: CSSProperties = { position: 'absolute', inset: -cell, ['--tile' as string]: `${cell}px`, animation: still ? undefined : 'drift 48s linear infinite' }
  return (
    <div className={className} style={frame} aria-hidden="true">
      <div style={slide}>
        <svg width="100%" height="100%">
          <defs>
            <pattern id={id} width={cell} height={cell} patternUnits="userSpaceOnUse">
              <path d={khatamPath(half, half, half)} fill="none" stroke={color} strokeWidth="1" />
              <path d={khatamPath(half, half, half * 0.46, Math.PI / 8)} fill="none" stroke={color} strokeWidth="0.75" />
              <circle cx={half} cy={half} r="1.6" fill={color} />
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill={`url(#${id})`} />
        </svg>
      </div>
    </div>
  )
}

/** A rule between two parts of a page: two hairlines that grow away from a star at their middle. */
export function Rule({ className, light }: { className?: string; light?: boolean }) {
  const [ref, seen] = useSeen<HTMLDivElement>('0px')
  const line = light ? 'bg-brass-light/40' : 'bg-brass/55'
  return (
    <div ref={ref} className={`flex items-center gap-4 ${seen ? 'seen' : ''} ${className ?? ''}`} aria-hidden="true">
      <span className={`reveal-line from-end h-px flex-1 ${line}`} />
      <Star size={30} outline className={`mark ${light ? 'text-brass-light' : 'text-brass'}`} />
      <span className={`reveal-line h-px flex-1 ${line}`} />
    </div>
  )
}

/** A large khatam turning very slowly, for a dark ground. */
export function Rosette({ className, size = 520 }: { className?: string; size?: number }) {
  const c = size / 2
  const rings = [0.98, 0.8, 0.62, 0.44, 0.26]
  return (
    <svg className={className} width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
      <g style={{ transformOrigin: 'center', animation: 'turn 240s linear infinite' }}>
        {rings.map((k, i) => (
          <path key={k} d={khatamPath(c, c, c * k, i % 2 ? Math.PI / 8 : 0)} fill="none" stroke="currentColor" strokeWidth={i === 0 ? 1.6 : 1.1} strokeOpacity={0.9 - i * 0.1} />
        ))}
        {Array.from({ length: 16 }, (_, i) => {
          const a = (Math.PI / 8) * i
          return <line key={i} x1={c} y1={c} x2={c + c * 0.98 * Math.sin(a)} y2={c - c * 0.98 * Math.cos(a)} stroke="currentColor" strokeOpacity="0.22" />
        })}
      </g>
    </svg>
  )
}
