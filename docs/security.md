# Security boundaries

Edgewarden is zero-knowledge only when clients encrypt sensitive vault fields before sending them. The server stores encrypted cipher payloads and attachment bytes, but account metadata, organization membership, audit metadata, and operational configuration are visible to the Worker and D1 administrators.

## Required practices

- Generate `JWT_SECRET`, `DATA_ENCRYPTION_SECRET`, and `BOOTSTRAP_SECRET` independently. Do not hash them before configuring Worker secrets.
- Treat the optional Push Relay Installation ID and key as secrets. Configure them through the administration page, where they are encrypted with `DATA_ENCRYPTION_SECRET`, or use `PUSH_INSTALLATION_ID` and `PUSH_INSTALLATION_KEY` Worker secrets as higher-priority overrides. Use one pair per deployment and never commit them; mobile Push Relay remains disabled unless both are configured.
- Keep public registration disabled unless needed. Prefer email-bound, single-use invitations and enable Turnstile on login and registration.
- Use HTTPS only. Refresh credentials for the Web Vault are HttpOnly, Secure on HTTPS, SameSite=Strict cookies; official clients receive protocol-compatible tokens.
- S3 and WebDAV backups require HTTPS endpoints that do not redirect. The ZIP itself is not encrypted as a whole. It can contain email addresses, master password hints, server password verifiers, and other account metadata alongside encrypted vault data. Store backups separately from `DATA_ENCRYPTION_SECRET` and test restoration periodically.
- Review audit events and rotate secrets after suspected compromise. Rotating `JWT_SECRET` invalidates signed tokens; rotating `DATA_ENCRYPTION_SECRET` requires re-encrypting persisted protected configuration first.

## Implemented defenses

- short-lived signed access, upload, download, Send, realtime, and action tokens with strict purposes and domain-separated signing keys derived from `JWT_SECRET`;
- refresh-token rotation and replay rejection;
- hashed refresh tokens, API keys, invitation codes, and auth-request access codes at rest;
- a separate random salt for each server-side master password verifier. A successful password login upgrades older verifiers, and backup restore hashes legacy raw verifiers before writing them to D1;
- AES-GCM protection for recoverable API keys, TOTP secrets, recovery codes, invitation codes, and auth-request access codes using purpose-specific keys derived from `DATA_ENCRYPTION_SECRET`;
- device session stamps and server-side revocation;
- Cloudflare IP/account rate limits plus hashed, persisted account login lockout;
- request body limits by content type;
- strict CORS allowlisting for same-origin, browser extensions, and configured origins;
- organization/collection authorization middleware and database ownership constraints;
- optimistic cipher revisions and unknown-field preservation;
- HIBP password checks using k-anonymity, with secrets omitted from requests;
- local-only QR decoding: selected authenticator images are processed in the browser and are not uploaded.

On a cache miss, the public website icon endpoint sends the requested hostname
to Google's favicon service. It forwards neither the full saved URL nor its
credentials. The Worker serves raster images from the upstream service and uses
a built-in icon for unsupported types.

No implementation can protect vault contents from a compromised browser, malicious extension, stolen unlocked device, or an attacker controlling the served JavaScript. Use Cloudflare account MFA, protected release branches, dependency review, and signed/reviewed changes.
