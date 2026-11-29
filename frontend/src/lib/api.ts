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
export interface Jwk {
  kty: string
  crv: string
  x: string
  y?: string
}
export interface Key {
  kid: string
  name: string
  jwk: Jwk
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
/** A key a directory seals with, as the person confirmed it. */
export interface PinnedDirectory {
  address: string
  kid: string
  jwk: Jwk
  pinnedAt: string
}
export interface Settings {
  lang: 'en' | 'ar'
  lockMinutes: number
  api: boolean
  /** The address of the directory in use, the identifier of the key confirmed for it, and every key ever confirmed. */
  directory: string
  directoryKey: string
  directories: PinnedDirectory[]
  requesters: Requester[]
}
/** What a directory says of itself, before the person confirms it. */
export interface DirectoryLook {
  address: string
  name: string
  kid: string
  jwk: Jwk
  pinned: boolean
}
/** What became of asking the directory to witness a seal. */
export interface Witnessing {
  status: 'witnessed' | 'not-set' | 'unconfirmed' | 'unreachable' | 'refused' | 'key-changed' | 'invalid'
  code?: string
  at?: string
  directory?: string
}
/** When a seal was made: proven by a directory, or only declared by its segment. */
export interface SealTime {
  status: 'proven' | 'declared'
  at: string
  by?: { kid: string; name: string }
  log?: { seq: number; hash: string }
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
  time?: SealTime
  fingerprint?: string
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
  /** checked: the rules of the format were applied; not-checked: the container, the seals and their times only. */
  content?: 'checked' | 'not-checked'
  valid: boolean
  sealed: 'all' | 'some' | 'none' | 'not-checked'
  integrity: 'intact' | 'unproven' | 'broken'
  chain: 'complete' | 'incomplete' | 'broken' | ''
  origin: 'known' | 'unknown' | 'refused' | ''
  segments: SegmentReport[]
  findings: Finding[]
}
/** One line of a payslip: the label as printed, and the label the vocabulary of the standard gives its code. */
export interface PayLine {
  code: string
  codeLabel?: Record<string, string>
  label: string
  kind: string
  base?: string
  rate?: string
  quantity?: string
  amount: string
}
export interface PayTotals {
  gross?: string
  contributoryBase?: string
  employeeContributions?: string
  taxableBase?: string
  incomeTax?: string
  net?: string
  employerContributions?: string
}
export interface Payslip {
  part: string
  month: string
  paidOn?: string
  daysWorked?: number
  hoursWorked?: number
  currency: string
  lines: PayLine[]
  totals: PayTotals
}
/** One part of a segment of an employee file, as its header lists it. `there` is false for a part the holder withheld. */
export interface HrPart {
  path: string
  type: string
  there: boolean
  months?: string[]
  byMonth?: boolean
  /** A part in JSON that bears a salt: once withheld, no guess of what it holds can be confirmed. */
  salted?: boolean
  document?: { kind: string; kindLabel?: Record<string, string>; title: string; issuedOn?: string }
}
export interface HrSegment {
  sequence: number
  employer: string
  inPost: boolean
  parts: HrPart[]
  payslips: Payslip[]
}
/** What an employee file holds, segment by segment. */
export interface HrContent {
  segments: HrSegment[]
}
export interface Drop {
  sequence: number
  path: string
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
  directory: 'none' | 'unconfirmed' | 'asked' | 'unreachable' | 'changed'
  keys: { kid: string; fit: 'same' | 'other' | 'unknown' }[]
  sealed: boolean
  /** What became of asking the directory to witness the seal set here, or the seals witnessed later. */
  witness?: Witnessing
  /** A seal of this file was made with a key of this computer and its date is only declared. */
  canWitness: boolean
  /** What an employee file holds; absent for any other format. */
  hr?: HrContent
  /** A copy prepared here to be shared, some parts withheld. */
  copy?: boolean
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
  /** Moves each time the application put the open files down: the lock fell, or nobody was there for the delay. */
  closed: number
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
  fingerprint?: string
  witness?: Witnessing['status']
  witnessedAt?: string
  witnessCode?: string
  /** "witness": a seal already set, whose date was witnessed afterwards from here. */
  act?: string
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
  /** The passphrase is forgotten: the keystore is set aside, kept whole at the path given, and the window is as on the first day. */
  setAside: () => call<{ path: string }>('POST', '/set-aside'),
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
  witness: (id: string) => call<Inspection>('POST', `/files/${id}/witness`),
  share: (id: string, drop: Drop[]) => call<Inspection>('POST', `/files/${id}/share`, { drop }),
  save: (id: string) => call<Saved>('POST', `/files/${id}/save`),
  close: (id: string) => call<void>('POST', `/files/${id}/close`),

  journal: () => call<JournalLine[]>('GET', '/journal'),
  saveSettings: (s: Pick<Settings, 'lang' | 'lockMinutes' | 'api'>) => call<void>('PUT', '/settings', s),
  lookDirectory: (address: string) => call<DirectoryLook>('POST', '/directory/look', { address }),
  pinDirectory: (address: string, jwk: Jwk) => call<void>('PUT', '/directory', { address, jwk }),
  clearDirectory: () => call<void>('DELETE', '/directory'),
  checkDirectory: () => call<{ state: 'same' | 'changed' | 'unreachable' | 'none'; kid: string }>('POST', '/directory/check'),
  forgetDirectoryKey: (kid: string) => call<void>('POST', `/directory/keys/${kid}/forget`),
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
