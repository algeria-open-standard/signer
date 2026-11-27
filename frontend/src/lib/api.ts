// What the window asks of the application: the JSON interface under /ui/,
// served by the application itself. Nothing here leaves the computer.

export class ApiError extends Error {
  code: string
  status: number
  constructor(code: string, status: number) {
    super(code)
    this.code = code
    this.status = status
  }
}

async function call<T>(method: string, path: string, body?: unknown, raw?: Blob): Promise<T> {
  let res: Response
  try {
    res = await fetch(`/ui${path}`, {
      method,
      headers: raw ? { 'Content-Type': 'application/octet-stream' } : body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
      body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined),
    })
  } catch {
    throw new ApiError('unreachable', 0)
  }
  const data = await res.json().catch(() => null)
  if (!res.ok) throw new ApiError(data?.error ?? 'invalid', res.status)
  return data as T
}

export interface Identifier {
  scheme: string
  value: string
}
export interface Party {
  name: string
  country?: string
  identifiers: Identifier[]
}
export interface Key {
  kid: string
  name: string
  jwk: { kty: string; crv: string; x: string }
  holder: Party
  createdAt: string
  replacedAt?: string
  imported?: boolean
}
export interface Requester {
  id: string
  kind: 'web' | 'software'
  name: string
  allowedAt: string
}
export interface Settings {
  lang: 'en' | 'ar'
  lockMinutes: number
  api: boolean
  directory: string
  requesters: Requester[]
}
export interface Finding {
  level: 'error' | 'warning'
  code: string
  message: string
  segment?: number
  path?: string
}
export interface SealReport {
  keyId: string
  valid: boolean
  kind: string
  role: string
  why?: string
  origin?: { level: string; status: string; holder?: Party; source?: string; why?: string }
}
export type Sealing = 'sealed' | 'unsealed' | 'invalid' | 'not-checked'
export interface SegmentReport {
  sequence: number
  createdAt?: string
  issuer?: Party
  sealing: Sealing
  covered: boolean
  seals: SealReport[]
  parts: { path: string; type: string; state: 'intact' | 'altered' | 'withheld' }[]
  chain?: 'first' | 'linked' | 'previous-missing' | 'broken'
}
export interface Report {
  format?: string
  valid: boolean
  sealed: 'all' | 'some' | 'none' | 'not-checked'
  integrity: 'intact' | 'unproven' | 'broken'
  chain: 'complete' | 'incomplete' | 'broken' | ''
  origin: 'known' | 'unknown' | 'refused' | ''
  segments: SegmentReport[]
  findings: Finding[]
}
export interface Inspection {
  id: string
  name: string
  size: number
  digest: string
  report: Report
  person: string
  issuer: Party | null
  canSeal: boolean
  whyNot?: 'sealed' | 'invalid'
  directory: 'none' | 'asked' | 'unreachable'
  keys: { kid: string; fit: 'same' | 'other' | 'unknown' }[]
  sealed: boolean
}
export interface Request {
  id: string
  kind: 'access' | 'seal'
  requester: string
  from: 'web' | 'software'
  createdAt: string
  status: string
  file?: Inspection
}
export interface State {
  version: string
  exists: boolean
  unlocked: boolean
  native: boolean
  settings: Settings
  requests: Request[]
  port: number
  apiRunning: boolean
  minPassphrase: number
}
export interface Challenge {
  directory: string
  organisation: string
  kid: string
  expires: string
  expired: boolean
  keyName: string
  known: boolean
}
export interface JournalLine {
  at: string
  file: string
  digest: string
  issuer: string
  person: string
  kid: string
  keyName: string
  requester: string
}
export interface KeyForm {
  name: string
  holder: Party
  key?: string
}
type Saved = { saved: boolean; content?: string; name?: string }

export const api = {
  state: () => call<State>('GET', '/state'),
  touch: () => call<void>('POST', '/touch'),
  create: (passphrase: string) => call<void>('POST', '/create', { passphrase }),
  unlock: (passphrase: string) => call<void>('POST', '/unlock', { passphrase }),
  lock: () => call<void>('POST', '/lock'),
  changePassphrase: (current: string, next: string) => call<void>('POST', '/passphrase', { current, next }),
  backup: () => call<Saved>('POST', '/backup'),
  restore: (backup: string, passphrase: string) => call<{ added: number }>('POST', '/restore', { backup, passphrase }),

  keys: () => call<Key[]>('GET', '/keys'),
  createKey: (form: KeyForm) => call<Key>('POST', '/keys', form),
  importKey: (form: KeyForm) => call<Key>('POST', '/keys/import', form),
  replaceKey: (kid: string) => call<void>('POST', `/keys/${kid}/replace`),
  savePublic: (kid: string) => call<Saved>('POST', `/keys/${kid}/save-public`),

  challenge: (text: string) => call<Challenge>('POST', '/challenge', { text }),
  prove: (text: string) => call<{ proof: string }>('POST', '/prove', { text }),

  open: (file: File) => call<Inspection>('POST', `/files?name=${encodeURIComponent(file.name)}`, undefined, file),
  pick: () => call<Inspection | { cancelled: true }>('POST', '/pick'),
  seal: (id: string, kid: string) => call<Inspection>('POST', `/files/${id}/seal`, { kid }),
  save: (id: string) => call<Saved>('POST', `/files/${id}/save`),
  close: (id: string) => call<void>('POST', `/files/${id}/close`),

  journal: () => call<JournalLine[]>('GET', '/journal'),
  saveSettings: (s: Pick<Settings, 'lang' | 'lockMinutes' | 'api' | 'directory'>) => call<void>('PUT', '/settings', s),
  approve: (id: string, kid: string) => call<{ file: Inspection | null }>('POST', `/requests/${id}/approve`, { kid }),
  deny: (id: string) => call<void>('POST', `/requests/${id}/deny`),
  forget: (id: string) => call<void>('POST', `/requesters/${id}/forget`),
  pairing: () => call<{ code: string; expires: string }>('POST', '/pairing'),
}

/** Hands a text to the browser as a file to keep: the way out when there is no system dialog (development). */
export function download(name: string, content: string | Blob) {
  const url = URL.createObjectURL(typeof content === 'string' ? new Blob([content], { type: 'application/json' }) : content)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 2000)
}
