# Support scope

Edgewarden is a focused, Cloudflare-native implementation of the Bitwarden
password-manager protocol. It is intended to provide a complete personal
password-manager experience and the basic organization features needed to
share vault items. It is not intended to reproduce the entire Bitwarden
business and enterprise platform.

This document is the product boundary, not merely a list of endpoints that
happen to exist today. A broken supported workflow is a compatibility bug. A
feature listed as out of scope is not implicitly planned just because the
official server implements it.

## Cloudflare platform rule

The Edgewarden server must remain deployable as one Cloudflare Worker plus
Cloudflare bindings. New server features are accepted only when they can be
implemented reliably within the Worker request/event model and the documented
limits of D1, R2, KV, Durable Objects, Queues, Cron Triggers and direct outbound
`fetch()` calls.

An optional third-party HTTP service may be integrated when the Worker can call
it directly and Edgewarden continues to operate without a separately hosted
companion process. This is why Turnstile, Bitwarden Push Relay, WebDAV and
S3-compatible backup targets fit the architecture.

The following dependencies do not fit the architecture and will be documented
as unsupported rather than emulated with a fragile partial implementation:

- An always-running Node.js, .NET or Rust process, container, or background
  daemon.
- A persistent host filesystem or a filesystem shared between requests.
- A locally hosted SMTP server, LDAP/Active Directory connector, directory-sync
  agent, or similar sidecar.
- Arbitrary inbound TCP/UDP services or protocols that cannot be terminated by
  Workers HTTP/WebSocket handling.
- Correctness that depends on long in-request jobs, process-local timers, or
  mutable in-memory state surviving between Worker invocations.

Cloudflare adding a suitable managed primitive may make a previously excluded
feature feasible. Such a feature still requires a security and compatibility
review before it enters the supported scope.

## Support levels

| Level                | Meaning                                                                                                                |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Core                 | Part of the complete personal-vault goal. Missing behavior and official-client regressions should be fixed.            |
| Basic                | Supported for ordinary small-team sharing, without enterprise parity.                                                  |
| Edgewarden extension | An operational feature provided by Edgewarden rather than a Bitwarden protocol commitment.                             |
| Out of scope         | Deliberately not promised. It may return an empty compatibility response when an official client expects the endpoint. |

## Personal accounts: core scope

Personal password-manager functionality is the primary compatibility target.
The goal is that a user can use Edgewarden as their normal vault with the
official Bitwarden clients, without falling back to the Edgewarden web app for
routine vault operations.

Core scope includes:

- Account registration, password login, logout, token refresh, API keys,
  password changes, account deletion, and session revocation.
  Official OAuth clients receive a refresh token in the response and retain
  their client ID on refresh. Edgewarden Web uses an HttpOnly refresh cookie.
  The official CLI can sign in with a personal API key and unlock the vault
  with the master password. API-key sign-in returns no refresh token. When
  the client supplies a device identifier, removing that device revokes
  its current session.
  Compatible official clients can register V1 or V2 accounts using open
  registration or an eligible organization or emergency access invitation.
  Open registration returns an email-bound, expiring token directly to the
  client. The first administrator and registrations requiring Turnstile use
  the Edgewarden web vault. New web registrations generate V2 encryption
  keys and ML-DSA-44 signing keys in the browser, including the bootstrap
  administrator and accounts created through Edgewarden invitation links.
- Account key initialization accepts the official V1 key pair or complete V2
  cryptographic state for an eligible fresh account. Existing keys are preserved,
  and changing the encryption format of existing records uses key rotation.
  Signed-in clients can look up another active account's public encryption key
  and its V2 signature proof. The response contains only public key material.
- The official SDK can repair a V1 account's mismatched or missing public and
  private encryption keys before upgrading it. Repair preserves the symmetric
  vault key and personal items. It returns confirmed memberships and incoming
  emergency access grants to the accepted state so their keys can be wrapped
  again, and removes revoked memberships. An organization must retain another
  active owner before the last owner's membership can be reset.
- Edgewarden Web can rotate the account encryption key while changing the
  master password for both V1 and V2 accounts. Personal encrypted records are
  updated in one transaction and existing sessions are revoked. Rotation
  requires finishing pending attachment uploads and invalidates
  account-restricted exports made with the previous key. During V2 rotation,
  the browser rewraps item keys, device and passkey credentials, and emergency
  grants. It preserves sealed item and attachment ciphertext and updates
  folders and Send keys. The
  official key rotation metadata endpoint lists eligible emergency contacts,
  trusted devices, and PRF passkeys. The official V1 password-change rotation
  endpoint accepts the same account format while preserving organization data.
  Edgewarden Web can read attachment names saved by older Edgewarden versions
  and updates their format during a web key rotation. The official
  password-change and independent rotation endpoints support complete V2
  key sets for master-password accounts. The initial V1-to-V2 upgrade can
  keep sessions by returning the client's encrypted upgrade token on sync
  and sending the official key-rotation notification. Other key rotations
  revoke existing sessions. Automatic upgrades are off by default and can be
  enabled in **Admin → Service Status**. Edgewarden Web can unlock upgraded
  accounts with their master password, read supported V2 records, and reopen
  an encrypted local snapshot offline. An already unlocked session can use
  the upgrade token to switch to the new key during sync. The web vault can
  create and edit personal V2 items, folders, and Sends.
  The web settings can also change a V2 account's master password, KDF, and
  email address while preserving its account encryption key.
  Changing the KDF revokes existing sessions and sends a logout notification
  that includes the device that made the change.
  Changing the master password replaces or clears its hint. A KDF change
  preserves the current hint, including a profile edit committed concurrently.
  Both changes cancel outstanding device-login approvals.
  Password and KDF changes and account key rotation recheck the device session
  when committing the change.
  Organization-controlled unlock methods remain outside this workflow.
- Official-client sync, account revision tracking, conflict detection, and
  background sync and device-login approval notifications when the optional
  Bitwarden Push Relay is configured. Explicit mobile push registration reports
  relay failures to the client so it can retry with the same device registration.
  Changing the installation key starts a new relay authentication. If the relay
  rejects a cached token, Edgewarden refreshes it once and retries the request.
  A relay registration that completes after the device was removed or its
  push token was cleared is unregistered again.
  When a token changes under the same relay registration ID, Edgewarden
  resends the current token if an older registration completes out of order.
  Registration includes only confirmed memberships in active organizations.
  If those memberships change during registration, Edgewarden resends the
  current organization list under the same device registration ID.
  Creating or deleting an organization and changing a membership refresh the
  organization's subscriptions on devices already registered with the relay.
- Official clients can set or reset the account avatar color. It is shared
  across devices through profile sync and included in instance backups.
  Users can clear their profile name and the Edgewarden password hint.
  Profile and avatar changes recheck the requesting session at commit time
  and advance the sync revision only when the update succeeds.
- Sign out all sessions from **Settings → Danger zone** using the master
  password. The Bitwarden security-stamp endpoint accepts a master password
  hash or a one-time account email code. The operation rechecks the requesting
  session at commit time and clears remembered two-step login sessions and
  outstanding device-login requests. Registered devices and passkeys are retained.
- Removing a device also closes that device's realtime connections while
  leaving other devices connected. Realtime tickets are checked against the
  device session before a connection is accepted.
  Official clients can deactivate a device and retrieve their own device's
  encrypted user key and public key for device trust rotation.
  Trust rotation accepts a master password hash or a one-time account email
  code. Rotation and removal of trust recheck the requesting session at commit time.
- All personal cipher types accepted by current clients, including login,
  secure note, card, identity, SSH key, bank account, driver license, and
  passport items.
- Custom fields, URI matching data, password history, per-item keys, reprompt,
  favorites, archive, trash, restore, and permanent deletion.
  Native clients can set or clear an archive date when saving from their vault
  or sharing an item. For shared items it applies to the requesting member's
  view.
  Trash entries stop appearing after 30 days. Scheduled maintenance advances
  the affected accounts' revisions so official clients refresh their trash.
  Edgewarden retains the encrypted records and files for instance recovery.
  Retrying an individual restore returns the current item without advancing
  its sync revision again. Trash, restore, and permanent deletion recheck the
  requesting account and device session in the same batch as the mutation.
  Creating, editing, sharing, and changing collection assignments also
  recheck the session before committing item, attachment, collection, and
  sync changes.
  Bulk archive and unarchive return the changed items for the client's
  local vault update, with shared items scoped to the requesting member.
  Archiving or unarchiving recoverable trash changes its archive state without
  restoring it. A request that changes no archive state returns HTTP 400.
  Edgewarden Web verifies the master password locally before opening a
  protected item or applying protected item actions, including offline.
  It can edit the reprompt preference and display masked password history.
- Personal folders, including moving organization items into a user's own
  folder without changing another member's view.
  Bulk moves and folder deletions advance the account sync revision while
  preserving each item's encrypted-data revision. Deleting a folder moves
  its items to the unfiled list. Edgewarden Web can move a selection of
  personal and shared items to a personal folder in one request.
  The official move API accepts an empty or omitted destination to clear
  folder assignments, including for recoverable items in the trash.
  Folder writes, bulk moves, and archive changes recheck the account and
  device session in the same D1 batch as the sync revision.
- Encrypted attachments backed by R2, with KV available as a constrained
  compatibility backend. Attachment uploads are scoped to the reserving
  account. A signed upload URL rechecks its issuing session and write access
  before publishing. Another active device of the same account can request a
  fresh URL for a pending upload. An authenticated retry after publication
  acknowledges the existing attachment and preserves its bytes. Download links
  recheck current account and device sessions and the item's access grants
  when reading attachment metadata and after opening the storage object,
  before streaming bytes. Deletion and upload cancellation recheck the device
  session when committing the change. Delete responses return
  the updated item so official clients can refresh their local state.
  Publishing or deleting an attachment advances the item's revision and
  rejects competing edits that were already using the earlier item state.
  Edgewarden Web can read legacy personal and organization attachments
  encrypted directly with the account or organization key. It can upgrade an
  editable legacy attachment by saving a separately keyed copy before removing
  the original. Upgrade legacy attachments before rotating the account vault key.
  Changing an item key requires pending uploads to finish or be canceled.
  Existing attachment metadata must be encrypted with the replacement key.
- Text and file Send, including passwords, recipient email verification with a
  configured mail provider, access limits, expiration, deletion, and public
  download flows. A file Send accepts one successful upload. Later attempts to
  renew the upload or replace the published file are rejected. Creating,
  editing, or deleting a Send and publishing a file recheck the device session
  in the transaction that commits the change. Successful text
  access or issuance of a file download link advances the owner's sync revision
  and notifies their clients of the updated access count. Editing a protected
  Send preserves its password when the client omits it or echoes the status marker.
  Owners can change or clear a Send's expiration date and access limit. A Send
  cannot expire after its deletion date, which can be up to 31 days away.
  Once a Send reaches its deletion date, scheduled maintenance advances the
  owner's sync revision so clients remove it from their Send list.
  Edgewarden Web displays these dates in the browser's time zone and preserves
  them when the owner edits other Send fields.
  Lowering the access limit below its current count blocks new access without
  changing the count. Issued links retain their allocated access when the
  owner lowers the limit.
  Changing recipients or password protection, or disabling or re-enabling a
  Send, invalidates previously issued codes, access tokens and download links.
  File downloads check the current Send policy and link expiration after
  opening storage, before streaming bytes. Responses are marked `no-store`.
- Optional password-hint email through the configured mail provider.
- Official-client email verification of protected actions through the configured
  mail provider. The code is scoped to the signed-in account, expires after
  five minutes, and succeeds once across standalone verification, personal API
  key management, account deletion, vault purge, account passkey management,
  and verification to manage two-step login or view its recovery code. Vault
  purge rechecks the requesting session at commit time. A personal purge removes
  personal items and folders, including folder assignments on shared items.
  Purging an organization requires a confirmed owner or administrator with full
  collection access.
- Account email verification and changes through the configured mail provider.
  Both the code request and the final change require an active device session
  when written. Legacy email changes that rewrap the vault key notify all
  devices to sign out.
- Account deletion from the login screen using a confirmation link sent to the
  account’s registered email address. The last active owner of an organization
  must add another owner, transfer ownership, or delete the organization first.
  Account deletion removes the account's devices and unregisters them from
  the Push Relay. Removing all devices also unregisters every device removed
  by the database transaction.
- TOTP and Steam Guard data stored in vault items.
- Account two-step login with authenticator TOTP, WebAuthn/passkeys, YubiKey
  OTP, or email through a configured provider, including recovery codes and
  trusted-device flows.
  The official clients and Edgewarden Web can remember a device for 30 days
  after successful two-step login. Remembered devices still authenticate
  normally and require a fresh second factor when trust expires or is revoked.
  Changing or removing an authenticator preserves the account recovery code.
  Changing any two-step login method rechecks the requesting device and
  invalidates outstanding device-login approvals and remembered two-step
  sessions when committed.
  Recovering with a two-step recovery code consumes it once, clears remembered
  two-step devices, signs out existing vault sessions, and invalidates
  outstanding device-login approvals. A device with an approval can finish
  sign-in using the recovery code. Both proofs are consumed together.
  This applies to recovery in Edgewarden Web and the official client's sign-in flow.
  With transactional email configured, the registered account address receives
  a security notice without credentials or links.
  Official-client WebAuthn two-step login uses the security-key connector and
  a device-bound, single-use challenge. Registered security keys must support
  WebAuthn user verification.
- Optional new-device email verification for password sign-ins without
  two-step login. Enable it under **Admin → Email** after configuring
  transactional email and verifying that the clients in use support it.
  With transactional email configured, a successful sign-in that registers
  a new device also sends a security notice. Accounts registered within the
  previous ten minutes are exempt. The notice contains no device name, IP
  address, or link.
- Account-login passkeys and login approval/auth-request flows supported by the
  official clients. Edgewarden Web can approve and receive V2 device logins
  and can enroll and use PRF-enabled passkeys for V2 vault unlock. The official
  clients' waiting screen receives approval on the anonymous SignalR hub.
  It fetches the result separately using the request's access code.
  The official device list includes the latest pending login approval for each
  registered device and clears it when the request is decided or expires.
  The pending approval list also includes unregistered devices. Once a more
  recent request has been created, an older request from that device cannot
  reappear in the list or be approved.
  Approving or rejecting a request rechecks the signed-in session and the
  responding device in the same write that records the decision.
  Account-login passkey management accepts a master password hash or a
  one-time email code. Management challenges expire on account-session
  revocation or account-key rotation. Enrollment, encryption setup, and
  deletion recheck the requesting device session when writing changes.
  A locked Edgewarden Web vault can request approval from another device on
  the same account. The request expires after two minutes and can be redeemed
  once by the requesting device's existing session. Password unlock works
  offline.
  An enrolled PRF passkey can still unlock the vault after an official client
  rotates the existing V2 account key. The old sessions are revoked.
  Adding or deleting a login passkey preserves existing sessions. A deleted
  passkey cannot sign in again. Use **Settings → Danger zone** to sign out
  existing sessions as well.
- Zero-knowledge emergency access for accounts on the same server,
  including view and takeover grants, configurable waiting periods, manual
  approval or rejection, and automatic approval after the deadline.
  The hourly maintenance task processes expired requests. Opening a grant also
  checks its deadline. With mail configured, automatic approval notifies both
  the grantor and the contact. The grantor also receives a reminder in the last
  24 hours, at least 24 hours after the request or previous reminder.
  A grantor can revoke an approved request while keeping the contact. A later
  approval issues fresh attachment links for the new request.
  Confirming, editing, removing, requesting, approving or rejecting a grant
  updates both accounts' sync revisions in the same transaction. These operations
  and account takeover require an active device session at commit time.
  Deleting an account removes its emergency access grants and invitations and
  advances the affected accounts' sync revisions in the same transaction.
  With transactional email configured, contacts accept an email invitation
  before the grantor confirms access. New contacts can register when policy
  permits. Pending invitations can be reissued after a backup restore.
  Grantors can edit the access type and waiting period in Edgewarden Web before
  or after acceptance. Editing a pending invitation preserves its link.
  Edgewarden Web can confirm and open emergency grants for V1 and V2 accounts.
  Approved view-only contacts can read personal item details and download
  attachments. The view reads the grant key, items and attachment metadata
  from one snapshot. Attachment links require an active grantor and contact
  session both when issued and when used.
  Takeover preserves the grantor's encryption key and uses the account's existing
  PBKDF2 or Argon2id configuration. It revokes existing sessions and remembered
  devices, clears outstanding login requests and challenges, and disables
  two-step login and new-device email verification for the recovered account.
- Website passkeys stored in login items. Imports preserve their encrypted
  `fido2Credentials` payload.
- Equivalent-domain settings and generated Bitwarden global domain rules.
  Vault sync includes enabled global rules. The settings endpoint also shows
  disabled rules and returns the saved custom groups for editing. Sync expands
  matches using the enabled rules. Edits send a settings refresh notification.
  An explicit `null` clears the corresponding setting. Changes from official
  clients apply to active custom groups and preserve disabled Edgewarden
  groups. Enabling a matching group replaces its disabled copy. Partial updates
  preserve omitted settings and verify the requesting session when committing.
- Bitwarden JSON import and export. Unencrypted and password-protected JSON are
  supported; password-protected files support PBKDF2-SHA256 and Argon2id.
  Edgewarden Web can transfer personal vaults with either account key format.
  JSON transfers preserve archive status and folder links, including when
  distinct folders share the same name.
  Personal item and folder imports recheck the account and device session in
  the same transaction that commits the data and sync revision. ZIP attachment
  uploads run after that transaction and can be retried.
  Account-restricted exports remain bound to their original account by design.
- Edgewarden Web offline unlock and cache, followed by server reconciliation
  and stale-edit protection when connectivity returns.
  This uses the local encrypted vault cache in an already loaded web app.
  The web app does not provide a PWA or service worker; opening or reloading
  the page while offline is not guaranteed.

“Complete personal support” applies to password-manager functionality. It does
not include every separate Bitwarden product or paid service attached to an
individual account. In particular, billing, subscriptions, and
hosted Bitwarden account services are outside this promise.

## Organizations: basic scope

Organizations are supported as a small-team encrypted-sharing feature. The
model intentionally stays simpler than current Bitwarden enterprise
organizations.

Basic organization support includes:

- Creating, renaming, and deleting an organization.
  Owners can confirm deletion with their master password or, when email is
  configured, a one-time code. Organization creation, renaming, and deletion
  recheck the requesting device before committing.
- Direct membership for existing Edgewarden accounts.
- Owner, administrator, manager, and member roles.
- Only owners and administrators manage membership. Managers with all-collection
  access can manage collection structure; restricted managers cannot. Vault item
  permissions follow collection grants regardless of the member's role.
  The member list reports whether a linked account has a master password and
  two-step login enabled. A passkey used only for account login does not count
  as two-step login.
  The official member list includes grants when requested with
  `includeCollections=true`. Member details and grants share the same snapshot
  with the requesting device's authorization.
- Official clients can revoke, restore, or remove organization memberships
  individually or in bulk. Revocation preserves the prior invitation or
  membership state and the collection assignments for restoration. Removing
  the membership leaves the personal account and vault intact.
- Confirmed members can leave an organization from the Edgewarden Web
  organization page or through the official API. The last active owner must
  transfer ownership or delete the organization first.
- Creating, renaming, and deleting collections.
  Owners and administrators can list all collection names in organization
  management. Their personal vault still shows only the collections granted to
  them. Sync and collection lists report the same effective vault permissions.
  Collection management reads names and grants together with current device
  authorization. Writes recheck the requesting device before committing.
- Granting a member access to selected collections, including read-only and
  hide-passwords permissions. Official clients can view and edit these
  assignments from the collection editor. Hide-passwords is a client display
  permission. Members with access to the collection still receive the encrypted
  item and the organization key, so a compatible official client can autofill
  the credential. Saving a name without assignments
  preserves existing access. Saving with explicit assignments detects
  concurrent edits made from the member editor. Bulk assignment adds or updates
  only the members in the request. Bulk deletion is atomic and requires every
  active or recoverable item to retain at least one collection.
- Sharing organization ciphers through one or more collections.
- Official-client sync of organizations, collections, permissions, and shared
  ciphers. Official organization item lists use confirmed membership and
  collection grants. The organization-wide list requires an owner or
  administrator with full collection access.
- The same organization administrators can create and edit items, change
  collection assignments, and use single-item or bulk trash, restore, and
  permanent deletion through the official management endpoints.
  Bulk organization restore returns fresh revisions for every selected item,
  including items already restored on another device. An empty restore
  selection leaves the organization unchanged.
- Bitwarden-compatible organization JSON import and export. Import preserves
  collection links and rechecks the account and device session, membership,
  and collection write permissions when committing the import. Encrypted
  exports in Edgewarden Web use a separate file
  password and are available to owners and administrators with full collection
  access. File attachments are included in full-instance backups.
- Editing and deleting shared ciphers according to the granted role and
  collection permissions. Editing, deleting, and restoring shared ciphers
  recheck write access when committing the change. Bulk trash, restore, and
  permanent deletion honor writable collection access when personal and shared
  items are selected together. Bulk restore from a user's vault returns
  writable selected items, including items already restored, with the revision
  each item has in the vault. An empty selection leaves the vault unchanged.
  Edgewarden Web can share and edit sealed V2 items
  with the organization's key. With hidden-password access, the web editor
  supports the item name, notes, and favorite state while preserving protected
  fields and collection assignments.
- Per-member favorites, archive state, and personal folder placement for a
  shared cipher. One member's view state does not alter another member's view.
  Edgewarden Web can favorite, archive, and unarchive a read-only shared item
  with the same personal-view behavior as official clients.
  Single-item favorite and folder changes recheck collection access and the
  account and device session when committing the member's view.
- Multiple owners represented through organization membership rather than a
  second owner field on the organization record. In the official member
  editor, an owner can promote a confirmed member, then change their own role
  once another active owner is in place. An active owner can also remove
  another owner's membership through the single or bulk member endpoint.

Organization administrators can add existing accounts directly or send an
email invitation through the configured provider. The invited address can
register when the instance permits invitation-based registration, or sign in
to an existing account. An administrator confirms the accepted membership
and the client wraps the organization key for the recipient. The invitation
retains the selected role and collection access. Only an existing owner can
invite or confirm a new owner. Pending invitations can be resent after a
backup restore. Sending, accepting, and confirming invitations recheck the
requesting device session before writing membership changes.

The schema reserves collection-level `manage` permission for protocol
evolution, but the current administration interface uses the simpler role-based
management model. This reserved field should not be read as a claim of full
Bitwarden flexible-collections parity.

Sharing preserves attachment metadata atomically with the item. Edgewarden Web
rewraps attachment metadata when sharing gives an unkeyed item its first item
key. During sharing, Edgewarden Web upgrades legacy attachments encrypted with
the personal vault key and verifies the item has not been edited elsewhere.
Pending attachment uploads also block sharing. The official
organization management view can upload attachments as an owner or
administrator with full collection access. Renewing or completing those
uploads requires the same permission.
When sharing a batch, ownership and collection assignments change in one
transaction. A pending upload on any selected item blocks the entire request.
Creating or sharing an item rechecks write access to every destination
collection in the transaction that commits the item and its collection links.
Changing an item's collections also rechecks its current links and the
member's permissions before committing the assignment.
Bulk item collection changes check the selected items together and commit
their assignments in one transaction.

Individual shared item changes notify accounts with access, with collection
IDs scoped to each recipient. An account that loses access receives a vault
refresh notification without item metadata. Membership changes notify the
affected account, including after removal. Bulk operations use vault refresh notifications.
Notifications are best-effort; server authorization applies independently of
notification delivery.

## Deliberately out of scope

The following official-server areas are not part of the compatibility promise:

- Organization groups and group-based collection assignment.
- Enterprise policies and policy enforcement.
- SSO, SAML, OpenID Connect, Key Connector, and Login with SSO.
- SCIM, directory connector/sync, domain verification, and account claiming.
- Organization API keys, service accounts, Secrets Manager, and provider or
  reseller portals.
- Enterprise event export, SIEM integration, and the official organization
  event model. Edgewarden maintains its own security audit log instead.
- Billing, subscriptions, licensing, plans, seat limits, sponsorships, and
  storage purchases.
- Families-specific administration and collections behavior beyond what the
  basic organization model can express.
- Official web-vault administrative pages or exact visual parity with the
  Bitwarden web vault.
- Hosting every non-password-manager Bitwarden product.

## Edgewarden extensions

These features are supported operational capabilities but are not claims of
official Bitwarden Server parity:

- Cloudflare-native deployment to Workers with D1 and R2 or KV.
- Turnstile protection for registration and password login.
- Configurable registration, deployment-password bootstrap, and one-time
  email-bound registration invites.
- Full-instance backup and restore of encrypted vault data, including attachment files,
  remote R2/S3/WebDAV destinations, integrity manifests, and pre-restore
  relationship validation.
- D1-backed immutable audit tombstones and administrative security logs.
- Administration UI for users, registration, invitations, backup, storage,
  audit, and encrypted Push Relay configuration and connection testing.

## Compatibility policy

Edgewarden implements behavior required by official clients rather than
matching the official database schema or internal service architecture. D1 and
Workers have different transaction, storage, and execution constraints, so an
intentional implementation difference is acceptable when the wire behavior and
security properties remain correct.

Compatibility is evaluated against the official CLI, browser extension,
desktop, Android, and iOS clients. The maintained acceptance matrix is in
[compatibility.md](compatibility.md). A future client release is not considered
supported until its relevant workflows have been tested, but failures in core
personal workflows remain high-priority compatibility bugs.

Unknown encrypted cipher fields should be preserved whenever possible. New
cryptographic account formats, key rotation protocols, or required sync fields
must be reviewed against the official server before Edgewarden advertises the
corresponding capability.
