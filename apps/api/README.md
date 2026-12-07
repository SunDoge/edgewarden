# API operations

Start with the root [deployment guide](../../README.md#deploy-to-cloudflare),
including the [required runtime secrets](../../README.md#required-runtime-secrets)
and [optional integrations](../../README.md#optional-integrations). Run the
project's `pnpm build` and `pnpm deploy` from the repository root; the deployment
script handles database initialization and migrations.

# Registration policy

The first account is always the administrator and requires a deployment secret:

```sh
pnpm exec wrangler secret put BOOTSTRAP_SECRET --config ../../wrangler.jsonc
```

`BOOTSTRAP_SECRET` is compared in constant time, is never stored in D1, and is
never returned by `/api/config`. Use a unique, randomly generated secret.

`ADMIN_PASSWORD` remains accepted as a compatibility alias for existing
deployments. New deployments should use `BOOTSTRAP_SECRET`.

`SIGNUPS_ALLOWED` controls registration without an invite and defaults to
`false`. `INVITATIONS_ALLOWED` controls registration with an active, unexpired
one-time invite and defaults to `true`. Set both as Worker variables. Neither
setting bypasses the deployment password required to create the first account.

Pass the `CloudflareBindings` as generics when instantiating `Hono`:

```ts
// src/index.ts
const app = new Hono<{ Bindings: CloudflareBindings }>();
```

# Blob storage

R2 is the default backend for encrypted attachments and attachment-inclusive
backups. Set `ATTACHMENT_STORAGE` to `r2` and bind `ATTACHMENTS_R2`.

For accounts that cannot enable R2, bind `ATTACHMENTS_KV` and set
`ATTACHMENT_STORAGE` to `kv`. KV remains a compatibility backend and limits each
object to 25 MiB. When both bindings exist, reads fall back to the other backend
to support migrations, while new writes follow `ATTACHMENT_STORAGE` (R2 by
default) and deletes remove both copies.

# Observability

Workers Logs is enabled in the root `wrangler.jsonc` with 10% head sampling. Invocation
logs are operational diagnostics only. Security audit events remain in D1. Do
not add email addresses, credentials, tokens, vault ciphertext, or raw request
bodies to `console` output.

# D1 point-in-time recovery

D1 Time Travel is always enabled for production D1 databases. The Workers Free
plan retains seven days of history. Before a risky migration, record the current
bookmark:

```sh
pnpm exec wrangler d1 time-travel info DB --config ../../wrangler.jsonc
```

To inspect the bookmark for a UTC/RFC3339 timestamp:

```sh
pnpm exec wrangler d1 time-travel info DB --config ../../wrangler.jsonc \
  --timestamp="2026-08-11T05:00:00Z"
```

Restoring overwrites the production database and cancels in-flight queries.
Stop application writes, record the current bookmark so the restore can be
undone, verify the target timestamp, and then run one of:

```sh
pnpm exec wrangler d1 time-travel restore DB --config ../../wrangler.jsonc --bookmark=BOOKMARK
pnpm exec wrangler d1 time-travel restore DB --config ../../wrangler.jsonc --timestamp=UNIX_TIMESTAMP
```

Afterward, verify user, cipher, attachment metadata, and audit-log counts before
resuming writes. Time Travel covers D1 only; restore R2/KV objects from an
attachment-inclusive Edgewarden backup when blob data also needs recovery.

# Turnstile authentication protection

Password login and account registration support optional Cloudflare Turnstile verification with separate widget actions. Configure both values in the Worker environment:

```sh
pnpm exec wrangler secret put TURNSTILE_SECRET_KEY --config ../../wrangler.jsonc
```

Set `TURNSTILE_SITE_KEY` as a Worker variable in Cloudflare. Turnstile is enforced only when `TURNSTILE_SECRET_KEY` is present; when enabled, the public site key is returned by `/api/config`. Restrict the production widget to the deployed hostname. For local testing, use Cloudflare's documented Turnstile test keys rather than production keys.

# Optional Worker configuration

These settings are intentionally absent from the portable Wrangler configs. Add only the features a deployment needs through Cloudflare Worker variables or secrets:

- `CORS_ALLOWED_ORIGINS`: comma-separated additional HTTPS origins allowed to call the API. Browser-extension origins are handled automatically. Do not add broad or untrusted origins.
- `WEBAUTHN_RP_ID`: passkey relying-party domain. Leave unset to use the request hostname. Changing it invalidates existing passkeys for that hostname.
- `WEBAUTHN_RP_NAME`: display name shown by passkey prompts; defaults to `Edgewarden`.
- `WEBAUTHN_ALLOWED_ORIGINS`: comma-separated canonical HTTPS origins accepted for passkey verification. Local development may use `http://localhost[:port]` or `http://127.0.0.1[:port]`; paths, credentials, and other HTTP origins are rejected.
- `YUBICO_CLIENT_ID` and `YUBICO_SECRET_KEY`: optional Yubico validation credentials. Configure both together as secrets. They override credentials encrypted in D1 through the admin UI.
- `EMAIL_FROM`: deployment override for the verified sender address. Setting it also enables email delivery.
- `EMAIL_PRIVACY_MODE`: `minimal` (default) sends generic Emergency Access notifications; `detailed` also identifies the event and actor.
- `EMAIL_PROVIDER`: `auto` (default), `cloudflare`, or `resend`. `auto` uses the native `EMAIL` binding first and Resend only when that binding is unavailable.
- `EMAIL_REPLY_TO`: optional verified reply-to address.
- `RESEND_API_KEY`: secret Resend API key, needed only for the Resend provider.
- `ADMIN_PASSWORD`: compatibility-only alias for `BOOTSTRAP_SECRET`. New deployments should not set it.

Store `TURNSTILE_SECRET_KEY`, `YUBICO_CLIENT_ID`, `YUBICO_SECRET_KEY`, and `RESEND_API_KEY` as
secrets. The CORS and WebAuthn settings are non-secret variables; keep them in
the deployment's Wrangler configuration to persist them across Git deployments.

## Optional transactional email

Email is disabled by default. Configure delivery under **Admin → Email**.
Account invitations and Emergency Access notifications are
sent after the database operation succeeds, using `waitUntil`; delivery failure
is recorded as an `email.failed` structured log and does not roll back the vault
operation. Messages can contain short-lived verification codes and invitation
credentials. Vault keys and master-password material stay out of email.

Account invitation mail contains the same short-lived, email-bound, single-use
invitation credential returned to the administrator. The credential is placed
in the URL fragment so browsers do not
send it in the HTTP request, Referer, or access logs. The registration page
copies it into memory and immediately removes the fragment from browser history.

The preferred configuration path is the administration page's Email tab. Its
settings are stored as an AES-GCM encrypted envelope in D1 under
`system.email.settings.v1`, including the new-device verification switch. Its
default is off. The Resend key is never returned by the API. Existing
Worker variables and secrets remain supported and override the corresponding D1
fields. `JWT_SECRET`, `DATA_ENCRYPTION_SECRET`, and `BOOTSTRAP_SECRET` must remain
deployment secrets and are intentionally not manageable through the application.

Administrators can find and copy deployment key names from **Settings → Cloudflare**
in Edgewarden. Set Worker variables and secrets in Cloudflare under
**Settings → Variables and Secrets**. The page also lists Wrangler bindings and
the separate Workers Builds variable for the post-deploy health check.

For Cloudflare Email Service, onboard and verify the sending domain, then
enter the sender in **Admin → Email** and select **Cloudflare** or **Auto**.
The Wrangler configs already contain the `EMAIL` send binding. For Resend,
verify the sender domain, select **Resend**, and enter the sender and API key
in the same form. Use **Send test email** to verify delivery before enabling
new-device verification. **Auto** selects Cloudflare when its binding is
available and uses Resend when the binding is absent.

When Worker overrides are present, save the desired settings in **Admin →
Email**, then use **Send test using saved settings** to verify the D1
configuration before removing the old Worker variables or secrets.

# Cryptographic secrets

Configure independent secrets for token signing and persisted configuration encryption:

```sh
pnpm exec wrangler secret put JWT_SECRET --config ../../wrangler.jsonc
pnpm exec wrangler secret put DATA_ENCRYPTION_SECRET --config ../../wrangler.jsonc
```

Each value must be an independently generated random string of at least 32 characters. `JWT_SECRET` signs access and other short-lived tokens. `DATA_ENCRYPTION_SECRET` encrypts persisted backup destination credentials and Yubico validation credentials. Rotating `JWT_SECRET` therefore does not make persisted configuration unreadable. Keep `DATA_ENCRYPTION_SECRET` stable and backed up securely; losing it makes those encrypted settings unrecoverable.
