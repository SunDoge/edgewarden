# Client compatibility

Edgewarden implements the Bitwarden password-manager protocol; it is not a drop-in implementation of every Bitwarden product. Personal password-manager functionality is the complete compatibility target, while organizations intentionally support basic encrypted sharing rather than enterprise parity. See the [support scope](support-scope.md) for the normative product boundary.

Bitwarden password-protected and unencrypted JSON imports preserve stored website passkeys in `login.fido2Credentials` and encrypt every credential field locally before upload. Password-protected files are decrypted only in browser memory and support both PBKDF2-SHA256 and Argon2id export parameters. Account-restricted exports cannot be moved to another server by design. Passkeys used to sign in to a Bitwarden account are RP-bound account credentials rather than vault items; create new account-login passkeys for the Edgewarden hostname after migration.

Cipher payloads preserve unknown top-level and type-specific fields. Mutations carrying `lastKnownRevisionDate` use optimistic concurrency control and return HTTP 409 instead of overwriting a newer revision.

## Automated CLI smoke test

Install the official `bw` binary with mise (`mise install`), point the test at a disposable account, and run:

```sh
BW_SERVER=https://edgewarden.example.com \
BW_EMAIL=compat@example.com \
BW_PASSWORD='disposable-password' \
pnpm test:compat:bw
```

The TypeScript test uses isolated temporary CLI profiles and covers password login, lock/unlock, repeated and bidirectional sync, folder CRUD, login/note/card/identity items, TOTP and custom fields, archive/trash/restore, and password-protected text and file Sends. It changes and clears a text Send's access limit and checks whether a recipient can still open it. It edits a vault item immediately after uploading an attachment and uses a second CLI profile to verify that the edit and the original file bytes sync. It also checks attachment ZIP export and deletion. Every CLI operation has a timeout, resources are registered for cleanup as soon as they are created, and the test deletes them in a `finally` block. Never target an important account.

The CLI also creates a note with an archive date and reads that date back after
sync.

The standard isolated Worker run also purges its disposable vault through
the official API. A second CLI profile first syncs the item, trash, and folder
fixtures, then verifies that ordinary sync removes them. The probe repeats the
check with a folders-only vault.

Run `pnpm test:compat:bw:local --api-key` to also check personal API key
login, master-password unlock, vault sync, and rotation. The CLI must reject
the old key for new logins and accept its replacement.

Run `pnpm test:compat:bw:local --portable-export` to verify JSON migration
between two disposable local accounts. The official CLI exports and imports
both an unencrypted file and a password-protected file. The destination
must recover the original folder, credentials, URI matching, TOTP, and custom
fields, and reject an export restricted to the source account.

To include organization sharing, run the extended suite on an isolated local Worker:

```sh
pnpm test:compat:bw:local --organization
```

The fixture provisions an owner and a restricted member. The CLI creates
collections, moves encrypted notes into the organization, and edits collection
grants. The second account must sync only the shared note, decrypt the name
of its attachment, and download the original file bytes. It gains write access
when granted and loses access after the grant is removed. The API scenario also
checks that a previously issued attachment download link stops working when the
item is moved to a collection the member cannot access.

The local CLI probe also checks that a read-only member can archive a shared
item in their own vault without changing the owner's view. Temporarily making
that member an administrator exposes unassigned collection names in the
organization catalog while keeping the member's item access scoped to their
existing grants. The probe then revokes,
restores, and removes the membership through the documented server endpoints.
The CLI also picks up a collection grant restored immediately after revocation
through normal `bw sync`, including changes made within the same second.
Both revocation and removal must hide the shared item on the next sync and
block an already issued download link while leaving the member's personal
vault accessible. Restoration must return the original read-only grant and
allow the CLI to decrypt and download the original attachment again.
The probe repeats the authenticated upload request after publication and checks
that the original attachment can still be decrypted after the retry.

To verify a writable collection grant with hidden passwords, run the same
fixture with the newer official CLI:

```sh
mise exec bitwarden@2026.11.1 -- pnpm test:compat:bw:local --organization-hidden-passwords
```

The member's `bw list items` and `bw get item` must hide the password, TOTP
key, password history, and hidden custom field values. The member can update
the notes. The owner must see that edit and retain the original values and
password history after syncing.

To verify a JSON migration between two organizations, run:

```sh
mise exec bitwarden@2026.11.1 -- pnpm test:compat:bw:local --organization-transfer
```

The CLI exports the source organization and imports into a destination with
a separate encryption key. The probe checks that a login keeps both of its
collection links, an owner-only note stays in its collection, and the login
password and TOTP still decrypt. The destination member starts with no access
to the imported items. Once granted a collection, the member can decrypt its
login but cannot export the organization. Organization JSON transfers carry
items and collection links. Membership grants and attachment files remain
outside this format.

### Two-step login

```sh
pnpm test:compat:bw:local --two-factor
```

The isolated Worker fixture enables an authenticator on a disposable account.
The official CLI must reject password-only login, accept a current TOTP code,
and unlock and sync the vault. The probe also checks remembered-device login,
one-time recovery codes, and immediate logout on the notification connection
after recovery. The CLI then signs in with the password and syncs again.
Use `--two-factor-recovery-login` instead to exercise the recovery-code
provider directly in the CLI password grant.

For new-device email verification, the official clients recognize HTTP 400
with `ErrorModel.Message` set to `new device verification required`. The API
test checks that response, the client's resend request, and login using the
resent code on the requesting device.

### Emergency account takeover

`pnpm test:compat:bw:local --emergency-takeover` creates disposable V1 and V2
accounts and a trusted contact. It changes the grant from view to takeover
before confirmation, wraps the owners' keys with the contact's public key,
checks that takeover needs approval, then resets each owner's
password over HTTP using the V1 and V2 request formats. V1 uses PBKDF2 and V2
uses Argon2id. The probe checks that password prelogin still returns the original
KDF parameters and salt, then derives the login hash from that response using
the web vault's encryption code. It signs in with the new password, decrypts a
note that predates recovery, and checks that the original password, access
token, and refresh token are rejected.

### WebAuthn security keys

Install Playwright in a disposable directory and use its Chromium build or
point `BW_CHROMIUM` to an installed Chrome or Chromium executable.

```sh
BW_PLAYWRIGHT_PACKAGES=/path/to/that-directory \
  pnpm test:compat:bw:local --security-key
```

The probe registers a virtual USB security key in Chromium and uses the
same-origin embedded and standalone connectors served by the local Worker.
It exercises both the Android HTTPS callback and the iOS request to
`/webauthn-mobile-connector.html` with its `bitwarden://webauthn-callback`
response. The probe captures each callback in Chromium and submits the browser
assertion to the Worker. It also verifies that an assertion cannot be reused
or submitted on another device and that a remembered device can sign in.
The iOS probe covers the connector protocol. Native iOS app handoff requires a
separate device test.

Run the same command with `--account-passkey` to test account sign-in
independently of two-step login. A PRF-capable virtual authenticator registers
a discoverable passkey for a V2 account. The probe then uses a real Chromium
assertion and the web vault's key code to unlock the same vault key and decrypt
an existing folder. It checks that the assertion can only be used once and
that passkey encryption can be updated with a separate one-time assertion
from a registered device. Passkey-management responses use one spelling for
each field. Adding and removing a passkey must preserve existing sessions,
and a fresh assertion from the removed credential must fail.

To also test rotation, add `--rotate-passkey-account` and set `BW_V2_SDK` as
described below. The official SDK rotates the V2 key. The probe verifies that
old access and refresh tokens fail and the same enrolled credential can
unlock the new key and read the folder.

### Device login

Install `@microsoft/signalr@10.0.0` and
`@microsoft/signalr-protocol-msgpack@10.0.0` in a disposable directory, then run:

```sh
BW_SIGNALR_PACKAGES=/path/to/that-directory pnpm test:compat:bw:local --device-login
```

The probe uses the official SignalR transport and MessagePack protocol against
an isolated local Worker. It waits past the default client timeout on both
the signed-in and anonymous connections, verifies approval on live and late
connections, decrypts the payload, and exchanges the request once for a vault
session. The probe retrieves the device trust keys, rotates their encrypted
wrappers over HTTP with a null optional device list, and checks that an
omitted device loses trust. The API tests also verify that a one-time email
code can authorize rotation and that a revoked session cannot commit it. It then
verifies that the official device deactivation route logs out only that device
and that changing the master password logs out both active devices.

## Official Chromium extension smoke test

Unpack the Chrome build from the [Bitwarden browser release](https://github.com/bitwarden/clients/releases/tag/browser-v2026.11.0).
Set the two paths below to the directory containing `manifest.json` and to a
separate directory with Playwright and its Chromium browser installed. The
extension runs in headed Chromium. On Linux without a display, prefix
`pnpm` with `xvfb-run -a`.

```sh
BW_BROWSER_EXTENSION=/path/to/unpacked-chrome-extension \
BW_PLAYWRIGHT_PACKAGES=/path/to/playwright-directory \
  pnpm test:compat:bw:local --browser-extension
```

Run the same command with `--browser-extension-v2` to use a V2 account
created with Edgewarden Web's registration keys and a sealed login item.
Both modes use a disposable browser profile, local Worker, and synthetic
account. The extension signs in through its self-hosted screen, decrypts a
synced item, and locks and reopens the vault with the master password. It also
autofills both fields of a matching login form. The harness
decrypts the extension's new and edited items with Edgewarden's vault code,
checks that the deleted item reaches the trash, and compares a downloaded
attachment with the original file.
At the end of the password-login run, a separate device changes the master
password. The extension must sign out on its own, then sign in with the new
password and decrypt the original fixture item.
Use `--browser-extension-password-change` to run this sequence by itself and
verify that the old master password hint was cleared. It also works with
`--browser-extension-v2`.
Both the CLI and Chromium probes also check that archive and unarchive
update the client's local vault immediately after the mutation.

Use `--browser-extension-organization` to edit a shared login as its organization
owner. The extension adds a hidden recovery code, reopens the item without a
manual sync, and edits its notes. The test reads the saved item back from the
local Worker and checks the decrypted code, password, notes, and collection links.

Use `--browser-extension-legacy-attachment` with the same extension and
Playwright paths to test **Fix encryption** on a V1 account. The local fixture
uses a file encrypted directly with the account key and no per-file key. The
probe checks that the extension replaces it with a keyed attachment, that
another session sees the replacement on sync, and that the extension
downloads the original filename and bytes.

Use `--browser-extension-device-login` to exercise **Log in with device**
in the official extension. The fixture registers the extension's device using
the standard password grant so the server recognizes it. The extension then
requests approval through its sign-in screen. The fixture approves from a
separate authenticated device using the request's public key. The extension
must then sign in and decrypt the synced item. The probe also checks that
both the device list and pending approval list show the new request and clear
it after approval.
Combine with `--browser-extension-v2` for a V2 account.

Use `--browser-extension-device-revocation` to sign in with two independent
Chromium extension profiles for the same account. The fixture deactivates one
registered device. That extension must return to sign-in on its own. A new
encrypted item is then created from another authenticated session, and the
retained extension must sync and decrypt it without signing in again. Combine
with `--browser-extension-v2` for a V2 account.

Use `--browser-extension-website-passkey` to register a passkey on a local
website through the extension and save it to an encrypted login item. The
probe signs the extension out by changing the fixture account's master
password on another device. After signing back in and syncing, the extension
must answer a fresh WebAuthn challenge. The probe checks the credential ID,
origin, relying-party hash, and signature against the original public key.
Combine with `--browser-extension-v2` for a V2 account.

Use `--browser-extension-new-device` to exercise email verification with the
same extension. The isolated Worker enables verification and captures test
mail through Wrangler Local Explorer. The extension must show the code prompt,
request a new code, and sign in with the resent code before syncing the vault.
This option also works with `--browser-extension-v2`.

## Official Linux desktop smoke test

Extract the amd64 Debian package from the [Bitwarden desktop release](https://github.com/bitwarden/clients/releases/tag/desktop-v2026.11.0)
with `dpkg-deb -x`. The harness requires Playwright, Bubblewrap, Xvfb, xauth
and xdotool. It starts the release executable under a private X display with
a disposable home directory and a read-only host filesystem.

```sh
BW_DESKTOP_BINARY=/path/to/extracted/opt/Bitwarden/bitwarden \
BW_PLAYWRIGHT_PACKAGES=/path/to/playwright-directory \
  pnpm test:compat:bw:local --desktop
```

Run the same command with `--desktop-v2` to register a fresh V2 account
using Edgewarden Web's key generation. Both fixtures require TOTP during
password login. The harness checks vault sync and decryption, then uses
the native lock shortcut and reopens the vault with the master password.
It compares a downloaded attachment with the original file and uses
Edgewarden's decryption code to verify the name and contents of a file
uploaded from the desktop app.

## Official Android smoke test

Install the [Bitwarden Android APK](https://github.com/bitwarden/android/releases/tag/v2026.11.1-bwpm)
on a disposable emulator whose AVD name starts with `edgewarden-`. Use a
throwaway CA from a temporary directory outside the repository for the local
HTTPS Worker. Install its certificate through
Android's **Settings → Security & privacy → More security & privacy →
Encryption & credentials → Install a certificate → CA certificate**.

```sh
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -keyout android-test-ca-key.pem -out android-test-ca.crt \
  -subj '/CN=Edgewarden Android Test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign'

BW_ANDROID_SERIAL=emulator-5554 \
BW_ANDROID_TEST_CA=/path/to/android-test-ca.crt \
BW_ANDROID_TEST_CA_KEY=/path/to/android-test-ca-key.pem \
  pnpm test:compat:bw:local --android
```

The harness resets Bitwarden data on the test emulator and connects the app
to a disposable Worker through ADB reverse forwarding. The default fixture
is V1. Use `--android-v2` to use Edgewarden Web's V2 registration and a sealed
SSH-key item. Both modes sign in with TOTP, check the synced SSH fingerprint,
and compare the downloaded attachment with the original file.

After `pnpm build`, use `--android-recovery` with the same environment variables
to test the app's **Recovery code** option. Add `--android-v2` to run recovery
on the V2 fixture. The harness follows the link to
Edgewarden Web, submits the fixture's recovery code in Chrome, and signs
back in through the Android app. It also verifies that recovery revokes an
independent device session that was still active after enabling TOTP.

On 2026-12-07, Bitwarden Android 2026.11.1 (build 22056) passed TOTP login,
SSH item sync and attachment download with V1 and V2 accounts on an
Android 15 emulator connected to a local Worker at Edgewarden `7d4e6cb`.
Both account versions also passed two-step login recovery, revoked an
existing device session, and signed back in.

## Edgewarden Web smoke test

Build the production web assets and use a separate directory with Playwright
and its Chromium browser installed.

```sh
pnpm build
BW_PLAYWRIGHT_PACKAGES=/path/to/playwright-directory \
  pnpm test:compat:bw:local --web-vault
```

Separate browser profiles open the same disposable account on an isolated Worker.
The probe scans a fixture QR image and checks that the saved login shows a
TOTP code. It cuts the first browser's network, triggers the inactivity lock,
and unlocks the cached vault with the master password. After reconnecting, it
must see an edit made while offline. It also checks that the server rejects
a stale edit with HTTP 409 and that the web vault keeps the editing draft.
In a browser set to Hong Kong time, it verifies that renaming a Send preserves
both its dates and that the owner can reschedule deletion and clear expiration.
Finally, it downloads a password-protected JSON export and imports it into a
V2 account, where the saved item must still generate a TOTP code. A fresh
navigation restores the Edgewarden Web session using its HttpOnly cookie and
checks that the refresh token stays in the cookie. The locked browser requests
device approval using that session. The other browser verifies the same
phrase and approves, and the locked browser then decrypts an existing item. Use
`--web-vault-v2` to run the same checks on a V2 source and V1 recipient.

The V1 run also shares a personal note with a legacy attachment from the Web
editor. It checks that sharing replaces the legacy attachment with a keyed
copy and that an organization member downloads the original filename and bytes.

## Release acceptance matrix

Run these checks against staging before publishing a release:

| Client | Required checks |
| --- | --- |
| `bw` CLI | Run the automated smoke test above |
| Browser extension | Run the Chromium password, device-login, device revocation, new-device verification, and website passkey modes with V1 and V2 accounts. Check lock/unlock, sync, create/edit/delete, autofill, attachments, and automatic sign-out after a password change. |
| Desktop | Run both Linux desktop smoke test modes above for password login, TOTP, lock/unlock, sync, and attachments |
| Android | Run the V1 and V2 Android smoke test modes for password login, sync, SSH-key items, attachment download, TOTP, and recovery |
| iOS | Password login, sync, attachment download, passkey/2FA |
| Edgewarden Web | Repeat the offline unlock, reconnect sync, stale-edit conflict, import/export, and QR TOTP scenarios with disposable V1 and V2 staging accounts. Repeat legacy attachment sharing with a V1 account. |

For mobile clients, also confirm `email_verified`, `amr`, user-decryption options, attachment URLs, and recovery-provider responses remain accepted. Record the tested client versions in the release notes.

## Native Rust SDK check (Plico / Warden)

The pinned Bitwarden Rust SDK accepts PascalCase names as Serde aliases, but
rejects a response containing both an alias and its canonical camelCase field.
Sync therefore emits only `userDecryption` and `userDecryptionOptions`; account
keys emit only `object`, including nested key-pair discriminators. The token
endpoint emits only `AccountKeys` and retains its separate SDK
decryption-options contract. Token requests accept the SDK's named device type
and the numeric value used by other clients. Distinct protocol
fields such as `masterKeyWrappedUserKey` and `masterKeyEncryptedUserKey` remain.

Build the sibling Warden probe, then test against an isolated local Worker:

```sh
cargo build --manifest-path ../warden-desktop/Cargo.toml --example plico_login_probe
node scripts/bw-compat-local.ts --demo --plico-probe=../warden-desktop/target/debug/examples/plico_login_probe
```

This runs Plico's real native input bindings and Rust SDK actor against the five
synthetic demo entries: password login, initial sync, browse details, refresh,
and lock clearing. The probe receives credentials on stdin and returns only
status/counts. The harness creates temporary D1 state and a trusted test leaf
certificate, then removes both. It does not change the deployed service or the
developer's local database. Without `--demo`, the harness registers a disposable
account in the isolated database. The regular `test:compat:bw:local` command keeps
running the official CLI's broader CRUD suite.

Validation for this change: 326 API unit/scenario tests plus four Worker-pool
tests pass, TypeScript checking passes, both five-item demo and freshly registered
empty-vault Plico probes pass, and the official CLI extended compatibility suite
passes (auth/session, sync, personal item types, lifecycle, attachments and Sends).

### V1 to V2 upgrade

Use Bitwarden CLI 2026.11.1 and the Node entry point of the official
`@bitwarden/sdk-internal` package (tested with `0.2.0-main.1293`).
The packages can be installed in a disposable directory outside this repository.

```sh
BW_V2_SDK=/path/to/sdk-internal/node/bitwarden_wasm_internal.js \
  mise exec bitwarden@2026.11.1 -- pnpm test:compat:bw:local --v2-upgrade
```

The harness uses an isolated Worker and D1 database. It creates a V1 account,
folder and note, then rotates the account with the official SDK. The SDK's
password login and account-key parsing are exercised on both V1 and V2.
A second SDK instance started before the rotation uses the sync response to upgrade its
in-memory key and decrypt the folder. The public key lookup is checked before
and after the rotation, including the SDK-generated V2 signature proof. The
probe checks refresh-token continuity and verifies that the official CLI can
read and edit the upgraded note. The CLI
also decrypts a second note and folder produced by Edgewarden Web's V2
encryption code. The
original CLI profile syncs, locks and unlocks once, then reads the edited note
using its existing login.

Append `--organization` to the same command to include a shared organization
item. The CLI moves the item into the organization before the owner upgrades.
The probe checks that account rotation preserves the organization's wrapped
item key, that the upgraded owner can edit the shared item, and that a second
member with a V1 account can decrypt the edit after syncing.

Append `--repair-v1-key-pair` instead to start with a mismatched V1 key pair.
The official SDK must repair it once, keep the symmetric vault key unchanged,
and then upgrade and decrypt the original vault. This mode uses a personal
account without an organization.

Append `--argon2-kdf` to change the upgraded V2 account to Argon2id using
the official SDK. The probe checks pre-login KDF parameters, verifies that
old access and refresh tokens are revoked, and uses the official CLI to
decrypt the same item after signing in again.
