import { useEffect, useRef, useState, type CSSProperties, type ElementType, type ReactNode } from 'react'

// Motion that waits to be seen: a block rises when it comes into view, a line
// is drawn, a seal is set. It happens once; scrolling back does not replay it.

/** True once the element has come into view. */
export function useSeen<T extends Element>(margin = '0px 0px -12% 0px') {
  const ref = useRef<T>(null)
  const [seen, setSeen] = useState(false)
  useEffect(() => {
    const el = ref.current
    if (!el || seen) return
    // a browser without the observer shows everything at once
    if (typeof IntersectionObserver === 'undefined') {
      const now = setTimeout(() => setSeen(true), 0)
      return () => clearTimeout(now)
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setSeen(true)
          observer.disconnect()
        }
      },
      { rootMargin: margin },
    )
    observer.observe(el)
    return () => observer.disconnect()
  }, [seen, margin])
  return [ref, seen] as const
}

/** A block that rises into place when it is first seen. `delay` staggers neighbours, in seconds. */
export function Reveal({ as: Tag = 'div', delay = 0, className, children, style }: { as?: ElementType; delay?: number; className?: string; children: ReactNode; style?: CSSProperties }) {
  const [ref, seen] = useSeen<HTMLElement>()
  return (
    <Tag ref={ref} className={`reveal ${seen ? 'seen' : ''} ${className ?? ''}`} style={{ ...style, ['--delay' as string]: `${delay}s` }}>
      {children}
    </Tag>
  )
}

/** Whether the person asked the system for less motion. */
export function prefersStill(): boolean {
  return typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches
}
