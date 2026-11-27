# The local API of AOS Signer

Version 1. It lets software on the same computer ask AOS Signer to seal a file
in an Algeria Open Standard format. The private key never leaves AOS Signer:
the software sends an unsealed file and gets the sealed file back, after the
person approved the request in the window of AOS Signer.

- **Address**: `http://127.0.0.1:47615`. Loopback only: nothing outside the
  computer reaches it. It listens only while AOS Signer runs and while "Local
  API" is on in its settings. A connection refused means the tool is not
  running (or not installed): say so to the person, and offer the other way,
  which always works: download the file, seal it in AOS Signer, upload it back.
- **Nothing is signed silently.** Every seal waits for an approval in the
  window, which shows who asks, whom the file is about, who issued it, and lets
  the person choose the key. A locked keystore must be unlocked first.
- **No answer holds a private key**, and no endpoint lists or exports keys.

## 1. Who may ask

A caller is one of two kinds.

**A web page**, known by its `Origin` header. The origin must be `https://…`
(or `http://localhost…` / `http://127.0.0.1…` for development). An origin asks
once to be allowed (`POST /v1/access`); the person allows it in the window, and
can remove it later in the settings. Until then it can only read
`GET /v1/status` and ask for access.

**Software that is not a browser** (no `Origin` header), known by a token sent
as `Authorization: Bearer <token>`. It gets the token once, by pairing: the
person clicks "Pair software" in the settings of AOS Signer, which shows an
eight-digit code good for two minutes and one use; the software sends the code
to `POST /v1/pair`. Three wrong codes end the pairing. Keep the token as a
secret of the software; AOS Signer keeps only its SHA-256.

## 2. Rules every request follows

- The `Host` header must be `127.0.0.1:47615` or `localhost:47615`; anything
  else gets `421` (a page of another site made to resolve to this computer
  names its own host).
- Every `POST` and every `DELETE` carries the header `X-AOS-Signer: 1`;
  without it, `400`. A plain form of another site cannot send it, so a browser
  always makes a preflight.
- Preflights (`OPTIONS`) are answered `204` for an allowed origin, and for any
  secure origin on `/v1/status`, `/v1/access` and `/v1/access/{id}`. The answer
  carries `Access-Control-Allow-Origin: <the origin>`,
  `Access-Control-Allow-Methods: GET, POST, DELETE`,
  `Access-Control-Allow-Headers: Content-Type, X-AOS-Signer, X-AOS-Filename`
  and, when the browser asks for it (`Access-Control-Request-Private-Network:
  true`), `Access-Control-Allow-Private-Network: true`. Other preflights get
  `403` without CORS headers.
- Answers are JSON (`application/json; charset=utf-8`), except the sealed file.
  An error is `{"error": "<code>"}` with the HTTP status below.
- At most 6 requests wait at the same time (`429`, `busy`). A request that
  waits more than 5 minutes expires.
- A request is known by its `id` to the caller that made it, and to nobody
  else. An identifier that is unknown, or that belongs to another caller, gets
  `404 {"error": "not_found"}` on every endpoint that takes one: the two cases
  are not told apart.
- Requests are kept in memory. They do not survive a restart of AOS Signer:
  after one, their identifiers get `404 not_found`, while allowed origins and
  paired software stay allowed. A caller that meets `404` on a request it made
  asks again.

## 3. Endpoints

### `GET /v1/status`

Whether the tool is there. Open to any secure origin and to any software.

```json
{ "app": "AOS Signer", "version": "0.1.0", "api": 1, "allowed": false }
```

For an allowed caller it adds `"locked": true|false` and `"keys": <number of
active keys>`. A locked keystore or zero keys does not prevent a request: the
person unlocks, or creates a key, when the request shows.

### `POST /v1/access`  (web pages)

Asks the person to allow this origin. No body.

- `200 {"status": "approved"}` when the origin is already allowed.
- `202 {"id": "<id>", "status": "pending"}`: the question shows in the window.
- `400 pair_instead` without an `Origin` header.

### `GET /v1/access/{id}?wait=<seconds>`

The state of that question: `{"id": "...", "status": "pending" | "approved" |
"denied" | "expired" | "withdrawn"}`. With `wait` (0 to 30) the answer is held
until the state changes or the time is up: poll with `wait=25` instead of a
tight loop. `404` for another origin than the one that asked.

### `DELETE /v1/access/{id}`

Takes the question back, for the origin that asked it: see "Withdrawing a
request" below.

### `POST /v1/pair`  (software that is not a browser)

```json
{ "name": "Payroll desktop", "code": "12345678" }
```

- `200 {"token": "<64 hex characters>"}`. `name` (1 to 80 characters) is what
  the person will see with each request.
- `403 code`: wrong or expired code, or no pairing in progress.
- `403 origin`: a browser tried to pair.

### `POST /v1/seals`

Asks for a seal. The body is the file itself, as bytes (64 MB at most). The
optional header `X-AOS-Filename` gives its name, percent-encoded UTF-8.

- `202 {"id": "<id>", "status": "pending"}`: the request shows in the window.
- `422 {"error": "not_sealable", "reason": "sealed" | "invalid"}`: said at
  once, the person is not asked. `sealed`: the last segment already bears
  seals. `invalid`: not a file of the standard, or a file that does not hold
  together.
- `403 not_allowed`: the origin is not allowed, or the token is unknown.
- `413 too_large`, `429 busy`.

Only the last segment is sealed, and only if it bears no seal (AOS Core 0.2):
`segment.json` is left byte for byte as it was, and `seals.json` is set right
after it. When the directory witnesses the seal, its receipt is in that
`seals.json`, beside the seal (AOS Seals 0.3, 6.3).

### `GET /v1/seals/{id}?wait=<seconds>`

`{"id": "...", "status": "pending" | "approved" | "denied" | "expired" |
"withdrawn"}`, held up to `wait` seconds as above. `404` for any other caller
than the one that asked.

Once `approved`, the answer also says with which key the file was sealed:

```json
{
  "id": "...",
  "status": "approved",
  "seal": {
    "kid": "<key identifier>",
    "holder": "SARL Atlas Conseil",
    "issuer": "same",
    "witness": { "status": "witnessed", "at": "2027-03-01T09:30:00Z", "directory": "directory.example" }
  }
}
```

- `kid` is the identifier of the key (RFC 7638 thumbprint), the one the sealed
  file carries; `holder` is the name its holder gave it in AOS Signer.
- `issuer` says how that holder stands to the issuer the file names, by the
  rule a reader applies (AOS Trust, 2.1): `same` when they have an
  identification number in common and none in conflict; `unknown` when the key
  carries no identification number, so that nothing ties it to the issuer;
  `other` when the holder is someone else.
- AOS Signer never answers `other`: a key held by another company than the
  issuer sets no seal. The person is told so in the window and the request goes
  on waiting for a key that may seal, a refusal, or its expiry. The value is in
  the contract for other tools that implement it.
- `witness` says whether the key directory witnessed the seal, and when (AOS
  Seals 0.3, section 6). Right after a seal is set, AOS Signer sends the
  fingerprint of that seal, signed with the same key, to the directory the
  person set, and puts the receipt it answers beside the seal, in the file.
  Nothing else leaves the computer for it, and the person is asked nothing
  more. `status` is one of:

  | `status` | Meaning | Also given |
  | --- | --- | --- |
  | `witnessed` | The receipt of the directory is in the file: the time of the seal is proven | `at` (the time the directory wrote, UTC, to the second), `directory` (its name) |
  | `not-set` | No directory is set in AOS Signer | |
  | `unconfirmed` | A directory is set and the person never confirmed its key | `directory` |
  | `unreachable` | The directory did not answer | `directory` |
  | `refused` | The directory answered no | `directory`, `code`: `unknown_key` (the key is not published there), `key_not_active` (replaced, revoked, or its holder closed), `rate_limited`, `wrong_directory`, `signature_invalid`, `invalid` |
  | `key-changed` | The directory answered with a receipt sealed with another key than the one the person confirmed: it is not kept | `directory` |
  | `invalid` | What the directory answered is not a receipt of this seal: it is not kept | `directory` |

  In every case but the first the file is sealed all the same, and the time of
  its seal is only declared. That matters on one day: if the key is ever
  revoked, a reader no longer believes a seal that no receipt places before the
  revocation (AOS Trust 0.3, 3.1). Tell the person, and that the date can
  still be witnessed afterwards in AOS Signer ("Verify a file", "Get the date
  witnessed") once the cause is removed. A caller that does not know `witness`
  ignores it: the member was added without changing the version of this
  contract.
- Nothing here is secret: it is what the sealed file and a directory say. Use
  it to tell the person which seal the file bears before relying on it, in
  particular when `issuer` is not `same`.

### `DELETE /v1/seals/{id}`

Takes the request back, for the caller that made it: see below.

### Withdrawing a request

`DELETE /v1/seals/{id}` and `DELETE /v1/access/{id}`, with the header
`X-AOS-Signer: 1`, by the caller that made the request (the same origin, or the
same token). Send it when the person cancels in your software, or leaves the
page: otherwise the request stays before them in AOS Signer until it expires.

```json
{ "id": "...", "status": "withdrawn", "withdrawn": true }
```

- A request that waited is `withdrawn`: it leaves the window of AOS Signer at
  once and can no longer be approved. No seal is set for it.
- A request that was answered already keeps its state, and the answer says so:
  `"withdrawn": false` with `status` `approved`, `denied`, `expired` or
  `withdrawn`. An approved file stays available as before.
- If the person approved at that very moment, the withdrawal waits for the
  seal to be set and answers `approved`: a request never reads as withdrawn
  while a seal was made for it.
- `404 not_found` for any other caller, and for an unknown identifier.

### `GET /v1/seals/{id}/file`

The sealed file, once `approved`: `200` with
`Content-Type: application/vnd.aos.<format>+zip` and a `Content-Disposition`
that proposes a name. `409 not_ready` before the approval, after a refusal or
after an expiry. The file stays available for about ten minutes.

## 4. The flow, for a web page

```js
const SIGNER = 'http://127.0.0.1:47615'
const post = (path, body, headers = {}) => fetch(SIGNER + path, { method: 'POST', body, headers: { 'X-AOS-Signer': '1', ...headers } })
const until = async (path) => {
  for (;;) {
    const state = await (await fetch(`${SIGNER}${path}?wait=25`)).json()
    if (state.status !== 'pending') return state.status
  }
}

async function sealWithSigner(file /* Blob */, name) {
  let status
  try {
    status = await (await fetch(SIGNER + '/v1/status')).json()
  } catch {
    return { missing: true } // not running: offer download, seal, upload
  }
  if (!status.allowed) {
    const asked = await (await post('/v1/access')).json()
    if (asked.status !== 'approved' && (await until(`/v1/access/${asked.id}`)) !== 'approved') return { refused: true }
  }
  const res = await post('/v1/seals', file, { 'X-AOS-Filename': encodeURIComponent(name) })
  if (res.status === 422) return { notSealable: (await res.json()).reason }
  if (!res.ok) return { failed: (await res.json()).error }
  const { id } = await res.json()
  if ((await until(`/v1/seals/${id}`)) !== 'approved') return { refused: true }
  return { sealed: await (await fetch(`${SIGNER}/v1/seals/${id}/file`)).blob() }
}

// when the person cancels, or leaves: the request leaves the window of AOS Signer
const withdraw = (kind /* 'seals' | 'access' */, id) =>
  fetch(`${SIGNER}/v1/${kind}/${id}`, { method: 'DELETE', headers: { 'X-AOS-Signer': '1' }, keepalive: true }).catch(() => {})
```

The sketch keeps the state alone; a real caller reads `seal` in the approved
answer and tells the person when `issuer` is not `same`.

### Browsers

A page served over `https` may call `http://127.0.0.1`: browsers treat the
loopback address as trustworthy, so the call is not blocked as mixed content.
Chromium asks for the private-network preflight described above, which AOS
Signer answers. If the page sets a Content-Security-Policy, its `connect-src`
must name `http://127.0.0.1:47615`.

**Not verified here.** A page served from a public `https` address that calls
the loopback address may meet the browser's own permission prompt for access
to the local network ("allow this site to connect to devices on your local
network", in recent versions of Chromium-based browsers; other browsers have
their own rules). If the person refuses it, the call fails like a tool that is
not running. This contract was exercised from pages served on the loopback
address only, where no such prompt shows: test it from your public address,
tell the person the prompt may come, and keep the other way (download, seal in
AOS Signer, upload) within reach.

**What the receiver of the sealed file must still do**: verify it. The file
comes back through the person's computer; verify the seal and check that its
key is the one the company registered, as for any file received.

## 5. What this API will not do

- Seal without the window, or remember an approval for later files.
- Seal with a key that AOS Signer holds as another company's than the issuer
  the file names.
- Keep a request across a restart.
- Return, list, create or delete keys.
- Send the file, its header or anything about the person to a directory: what
  is sent to have a seal witnessed is its fingerprint, signed.
- Have a seal witnessed on request: witnessing follows a seal set here, or is
  asked by the person in the window.
- Seal a segment that is not the last, or one that already bears a seal.
- Listen on another address than the loopback.
