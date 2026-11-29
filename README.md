# AOS Signer

The seal keys of a company, kept on its own computer.

AOS Signer is the desktop tool of [Algeria Open Standard](https://github.com/algeria-open-standard/standard).
It creates the key pair of a company, keeps the private half encrypted on the
computer of that company, and sets the company's seal on files in the formats
of the standard (`.hr`, `.firm`, `.books`, `.invoice`). The software that writes those files (payroll,
accounting, any other) never holds a key: it exports a file, AOS Signer seals
it.

[العربية](README.ar.md)

| | |
| --- | --- |
| This repository | https://github.com/algeria-open-standard/signer |
| The standard: specification, formats, reference tool | https://github.com/algeria-open-standard/standard |
| The site and the key directory, where the download is | https://github.com/algeria-open-standard/directory |

## What it does

The window opens on reading. A file is opened, verified and read, and a copy
of it prepared, with no key, no passphrase and nothing written on the
computer. Sealing is the part that asks for a keystore: it is set up the day
it is wanted, and its sections (Seal a file, Keys, Prove a key, Journal, and
the settings once a keystore protects them) ask for the passphrase when they
are entered, then let the person through to where they were going.

- **Open a file**: the one way a file comes in, chosen or dropped anywhere on
  the window. It is verified and read; from there the person prepares a copy
  to share, or, with the keys open, sets its seal.
- **Keys**: create a key, or import one made by the reference tool
  (`aos keygen`); export its public half as the `key.pub.json` the key
  directory expects; mark a key as replaced.
- **Prove a key**: answer the challenge of a key directory, to show that a
  deposited key is yours.
- **Seal a file**: the file is shown first (whom it is about, who issued it,
  what each segment bears); the seal is set on its last segment, whose header
  is left byte for byte as it was; the result is read again before it is saved.
- **Have its date witnessed**: right after a seal is set, the key directory is
  asked to witness it, and its receipt is put beside the seal, in the file
  (AOS Seals 0.3, section 6). No further question is asked. When the directory
  is not set, does not answer or refuses, the file is sealed all the same and
  the screen says that its date is only declared, what to do, and what that
  costs: the day a key is revoked, readers stop believing the seals no receipt
  places before the revocation. A seal already set can be witnessed afterwards,
  from the open file.
- **Verifying**, on "Open a file": sealed, partly sealed, not sealed or invalid, never a bare
  "valid"; then integrity, chain and origin, each on its own; and for each seal
  whether its date was witnessed by a directory, or is only declared.
  Under the verdict of an employee file, its payslips are laid out month by
  month, each beside what the seal of its employer is worth; a part the holder
  withheld is named by its path and nothing is said of what it held.
- **A copy to share**, from an open employee file (the format `.hr`, section
  10): its holder gives part of it, the last three payslips for a bank for
  example. The person ticks what the copy keeps; the rest is withheld, the
  seals and their receipts stay valid, and the copy is read again before it is
  saved. It uses no key: like reading, it works while the keystore is locked,
  and before one was ever made. A part written by year is given whole or not at
  all; an attached document that may show what is withheld is pointed out;
  the file that was opened is never changed.
- **The open file stays open.** Going to another section and coming back
  finds the file where it was left, with the copy begun of it and what was
  ticked. It is closed by "Close the file", by opening another, by the lock, or
  when nobody has been there for the delay of the settings (10 minutes unless
  changed): the application then forgets every open file, the one being read
  too, whether the keystore is open, locked or was never made. A screen left
  alone does not go on showing a file.
- **The passphrase is asked for where it is needed.** With the keystore locked,
  an act that needs it (sealing the open file, having a date witnessed, changing
  the directory) asks for the passphrase over the window and goes on once it is
  given; put off, it leaves things as they were. Locked, the settings show the
  directory and the key confirmed for it, to be read and checked, not changed.
- **Any format of the standard, by its media type.** The container, the chain,
  the seals and their dates are verified whatever the format, and any format
  is sealed. The content is checked for `.hr` only, the format whose rules
  this tool holds: of a `.firm`, a `.books` or an `.invoice` the window
  says that the content was not checked, and never heads such a file "valid".
- **Local API**: other software on the same computer can ask for a seal. Every
  request waits for an approval in the window. See [API.md](API.md).
- **Journal**: what was sealed, for whom, with which key, asked by whom, and
  whether the directory witnessed its date. No line is rewritten: a date
  witnessed afterwards gets a line of its own.

English and Arabic, right to left included. It works offline; the only requests
it ever makes are to the key directory you set, and they carry no file:

| To the directory | What is sent |
|---|---|
| `GET /.well-known/aos/directory-key.json` | nothing: the key the directory seals with is read |
| `GET /keys/<kid>.json` | the identifier of a key found on a seal, to learn whose it is |
| `POST /witness` | the fingerprint of a seal just set, signed with the key that set it |

## The directory, and the key it seals with

A directory is known by the key it seals its answers and its receipts with.
When you set its address in Settings, AOS Signer fetches that key once and
shows its identifier; you compare it with the one the directory publishes, and
confirm. The key is then kept (`settings.json`), and everything the directory
says is checked against it: whose key sealed a file, and every receipt.

**When the directory changes its key**, AOS Signer stops believing it: its
answers are shown as not believed, and a receipt it seals with the new key is
not kept. "Check the key" in Settings says so, and lets you look at the new key
and confirm it. Keys you confirmed before stay believed for the receipts made
under them, and each can be forgotten there.

## Where the keys are, and how they are kept

One file, `keystore.json`, in the configuration directory of the user
(`%AppData%\AOS Signer` on Windows, `~/.config/AOS Signer` on Linux), with
`settings.json` and `journal.json` beside it.

- The private half of a key (an Ed25519 seed) is encrypted with
  **XChaCha20-Poly1305** under a key drawn from the passphrase by **Argon2id**
  (3 passes, 64 MiB, 4 lanes, 16-byte salt: the second setting of RFC 9106).
  Each seed is bound to the identifier of its key.
- The passphrase is never written. The key drawn from it stays in memory while
  the keystore is unlocked, and is wiped when it locks: on demand, after a
  delay without activity (10 minutes unless changed), and when the window
  closes.
- The public halves, the names and the holders are in clear: they are public.
- A backup is the same encrypted content; restoring it asks for the passphrase
  it was made under. It serves the day the computer is lost or fails, not the
  day the passphrase is forgotten.
- **A forgotten passphrase cannot be recovered**, by anyone. The way out is
  "Passphrase forgotten?", where the passphrase is asked for: the keystore is
  set aside, not erased (`keystore.forgotten-<date>.json`, in the same
  directory), and a new one is made under a new passphrase. The settings and
  the journal stay. What the earlier keys sealed is verified as before; a new
  key is created and deposited in the directory, and the earlier one is marked
  there as replaced, which the directory lets its holder do without the key
  (the account and its second factor are what it asks). Replaced, not revoked:
  revoking is for a key someone else may hold, and stops the seals whose date
  no directory witnessed from being believed. If the passphrase is found
  again, the file set aside is restored like a backup.

What this does not protect against: software already running as the same user
while the keystore is unlocked. A hardware key or the keystore of the system
would be the next step.

## Building

It is a [Wails 3](https://v3.wails.io) application: a Go program that opens
its own window on the web view of the system (WebView2 on Windows, WebKitGTK on
Linux), with a React interface embedded in the executable.

Needs Go 1.26, Node 24 and pnpm 9.

```sh
cd frontend && pnpm install && pnpm exec tsc && pnpm exec oxlint src && pnpm check:wording && pnpm exec vite build && cd ..
go vet ./... && go test ./internal/...
```

**Windows**

```sh
go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
wails3 generate syso -arch amd64 -icon build/windows/icon.ico -manifest build/windows/wails.exe.manifest -info build/windows/info.json -out wails_windows_amd64.syso
go build -tags production -trimpath -buildvcs=false -ldflags="-w -s -H windowsgui" -o bin/aos-signer.exe .
```

The executable needs the WebView2 runtime, which Windows 10 and 11 have.

**Linux** (Ubuntu 24.04 or Debian 13)

```sh
sudo apt install build-essential pkg-config libgtk-4-dev libwebkitgtk-6.0-dev
go build -tags production -trimpath -buildvcs=false -ldflags="-w -s" -o bin/aos-signer .
```

The same recipes are in `Taskfile.yml` (`task build:windows`, `task
build:linux`) and in `.github/workflows/build.yml`, which builds both and
publishes a SHA-256 beside each.

## Working on it

```sh
AOS_SIGNER_DIR=.scratch go run ./cmd/devui      # the interface on http://127.0.0.1:47616, without the window
cd frontend && pnpm dev                          # or with hot reload, on http://127.0.0.1:9245
```

`cmd/devui` serves the same handlers to a plain browser, on a scratch keystore
(it refuses to start without `AOS_SIGNER_DIR`). It is never shipped.

| Folder | What is there |
|---|---|
| `main.go` | the window, the system dialogs, the single instance |
| `internal/aos` | the core of the standard in Go: container, seals, trust, `.hr` |
| `internal/keystore` | the encrypted keystore |
| `internal/core` | the application without its window: files, seals, requests, journal, settings |
| `internal/localapi` | the local API |
| `internal/ui` | what the window asks of the application (`/ui/…`, served to the window only) |
| `frontend` | the interface: React 19, Vite, Tailwind 4; texts in `src/i18n` |

The examples of the standard are the test vectors, and each format says in
`examples/vectors.json` what a conforming reader says of each file.
`sh scripts/vectors.sh` copies the examples of every format, their
`vectors.json` and the vocabularies of `.hr` into `internal/aos`; the tests
read those files and keep no table of their own. On `.hr` they compare the
five answers, each segment with the time of each seal, and the findings by
code, level and segment. On the other formats they compare what the core
gives, and that the content is said not to be checked. When the repository of the standard is
beside this one and Node is installed, the tests also hand a file sealed here
and a proof made here to the reference implementation, and check that it
reads a seal witnessed here as sealed, its time proven. A directory is stood in
for over real HTTP in the tests of `internal/core`; to run the same test
against a directory that really runs, name it and the `key.json` of a key it
publishes for the issuer of the unsealed example:

```sh
AOS_DIRECTORY=http://127.0.0.1:8190 AOS_DIRECTORY_KEYFILE=<key.json> go test ./internal/core/ -run TestAgainstARunningDirectory -v
```

`internal/aos` is the second implementation of the standard: version 0.2 of the
core, 0.3 of the seals and of trust (the time of a seal, witnessed by a
directory). It belongs in the repository of the standard (`impl/go`), where other
software can use it; it is here until it is moved.

## Checksums

The SHA-256 of each published build is listed in [CHECKSUMS](CHECKSUMS), with
its version, its file name and its size. The site of the standard shows the
same value beside its download, so that the two can be compared: a file whose
SHA-256 is the one listed in both places is the file that was published.

```sh
(Get-FileHash .\aos-signer-0.1.0-windows-amd64.exe -Algorithm SHA256).Hash.ToLower()   # Windows, in PowerShell
sha256sum aos-signer-0.1.0-linux-amd64                                                  # Linux
```

`CHECKSUMS` is written by `node scripts/checksums.mjs` from the files in
`bin/`, never by hand. Run it after each build that will be published; the
site refuses to build when the file it offers has another SHA-256 than the one
listed here.

## Before publishing a build

- Run `node scripts/checksums.mjs` and publish `CHECKSUMS` with the build.
- The Windows build is not signed: on first launch it shows "Windows protected
  your PC" (SmartScreen, unknown publisher). The checksum is what lets a person
  check the file; it does not remove that warning.
- A checksum shows that a file is the one that was published. It does not show
  that the build matches this source: for that, the build must be one anyone
  can reproduce, which is not established yet.
- There is no installer and no update check yet.

## Licence

Apache-2.0.
