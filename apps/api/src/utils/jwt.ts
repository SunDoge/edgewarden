import { sign, verify } from "hono/jwt";
import * as v from "valibot";
import { LIMITS } from "../config";

export type JwtPurpose =
  | "realtime"
  | "attachment-upload"
  | "attachment-download"
  | "send-file-download"
  | "send-access"
  | "account-registration"
  | "account-deletion"
  | "account-passkey"
  | "two-factor-authenticator"
  | "two-factor-provider";

export async function deriveJwtPurposeSecret(
  secret: string,
  purpose: JwtPurpose,
): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`edgewarden:jwt-purpose:v1:${purpose}:${secret}`),
  );
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

const JwtPayloadSchema = v.object({
  typ: v.literal("access"),
  aud: v.literal("edgewarden-api"),
  sub: v.pipe(v.string(), v.minLength(1)),
  email: v.string(),
  name: v.nullable(v.string()),
  email_verified: v.boolean(),
  amr: v.tuple([v.literal("Application")]),
  sstamp: v.pipe(v.string(), v.minLength(1)),
  did: v.optional(v.string()),
  dstamp: v.optional(v.string()),
  client_id: v.optional(v.string()),
  iat: v.number(),
  exp: v.number(),
  iss: v.literal("edgewarden"),
  premium: v.literal(true),
});

const RealtimeTicketClaimsSchema = v.object({
  sub: v.pipe(v.string(), v.minLength(1)),
  sstamp: v.pipe(v.string(), v.minLength(1)),
  did: v.optional(v.pipe(v.string(), v.minLength(1))),
  dstamp: v.optional(v.pipe(v.string(), v.minLength(1))),
  typ: v.literal("realtime"),
  exp: v.number(),
});

const RegistrationClaimsSchema = v.object({
  email: v.string(),
  name: v.nullable(v.string()),
  typ: v.literal("account_registration"),
  exp: v.number(),
});

const AccountDeletionClaimsSchema = v.object({
  sub: v.pipe(v.string(), v.uuid()),
  email: v.string(),
  sstamp: v.pipe(v.string(), v.minLength(1)),
  typ: v.literal("account_deletion"),
  exp: v.number(),
});

const AttachmentDeviceSchema = v.optional(
  v.object({
    identifier: v.pipe(v.string(), v.minLength(1)),
    stamp: v.pipe(v.string(), v.minLength(1)),
  }),
);

const AttachmentUploadClaimsSchema = v.object({
  userId: v.pipe(v.string(), v.minLength(1)),
  securityStamp: v.optional(v.pipe(v.string(), v.minLength(1))),
  device: AttachmentDeviceSchema,
  cipherId: v.pipe(v.string(), v.minLength(1)),
  attachmentId: v.pipe(v.string(), v.minLength(1)),
  fileName: v.pipe(v.string(), v.minLength(1)),
  key: v.pipe(v.string(), v.minLength(1)),
  fileSize: v.pipe(v.number(), v.integer(), v.minValue(1)),
  typ: v.literal("attachment_upload"),
  exp: v.number(),
});

const AttachmentDownloadClaimsSchema = v.object({
  userId: v.pipe(v.string(), v.minLength(1)),
  securityStamp: v.pipe(v.string(), v.minLength(1)),
  device: AttachmentDeviceSchema,
  cipherId: v.pipe(v.string(), v.minLength(1)),
  attachmentId: v.pipe(v.string(), v.minLength(1)),
  storageKey: v.pipe(v.string(), v.minLength(1)),
  emergencyAccessId: v.optional(v.pipe(v.string(), v.minLength(1))),
  emergencyAccessRevision: v.optional(v.pipe(v.number(), v.integer())),
  organizationAdmin: v.optional(v.literal(true)),
  typ: v.literal("attachment_download"),
  exp: v.number(),
});

const SendFileDownloadClaimsSchema = v.object({
  sendId: v.pipe(v.string(), v.minLength(1)),
  fileId: v.pipe(v.string(), v.minLength(1)),
  storageKey: v.pipe(v.string(), v.minLength(1)),
  policy: v.optional(v.string()),
  jti: v.pipe(v.string(), v.minLength(1)),
  exp: v.number(),
});

const SendAccessTokenClaimsSchema = v.object({
  sub: v.pipe(v.string(), v.minLength(1)),
  typ: v.literal("send_access"),
  policy: v.optional(v.string()),
  send_id: v.optional(v.string()),
  send_email: v.optional(v.string()),
  type: v.optional(v.literal("Send")),
  iat: v.number(),
  exp: v.number(),
});

const TwoFactorAuthenticatorClaimsSchema = v.object({
  sub: v.pipe(v.string(), v.minLength(1)),
  key: v.pipe(v.string(), v.minLength(1)),
  sstamp: v.pipe(v.string(), v.minLength(1)),
  typ: v.literal("two_factor_authenticator"),
  exp: v.number(),
});

const TwoFactorProviderClaimsSchema = v.object({
  sub: v.pipe(v.string(), v.minLength(1)),
  provider: v.pipe(v.number(), v.integer()),
  sstamp: v.pipe(v.string(), v.minLength(1)),
  typ: v.literal("two_factor_provider"),
  exp: v.number(),
});

export type JWTPayload = v.InferOutput<typeof JwtPayloadSchema>;
export type RealtimeTicketClaims = v.InferOutput<
  typeof RealtimeTicketClaimsSchema
>;
export type AttachmentUploadClaims = v.InferOutput<
  typeof AttachmentUploadClaimsSchema
>;
export type AttachmentDownloadClaims = v.InferOutput<
  typeof AttachmentDownloadClaimsSchema
>;
export type SendFileDownloadClaims = v.InferOutput<
  typeof SendFileDownloadClaimsSchema
>;
export type SendAccessTokenClaims = v.InferOutput<
  typeof SendAccessTokenClaimsSchema
>;

async function verifyJwtClaims<
  TSchema extends v.BaseSchema<unknown, unknown, v.BaseIssue<unknown>>,
>(
  token: string,
  secret: string,
  schema: TSchema,
): Promise<v.InferOutput<TSchema> | null> {
  try {
    const payload = await verify(token, secret, "HS256");
    const result = v.safeParse(schema, payload);
    return result.success ? result.output : null;
  } catch {
    return null;
  }
}

export async function createJWT(
  payload: Omit<
    JWTPayload,
    "typ" | "aud" | "iat" | "exp" | "iss" | "premium" | "email_verified" | "amr"
  > & { email_verified?: boolean },
  secret: string,
  expiresIn: number = LIMITS.auth.accessTokenTtlSeconds,
): Promise<string> {
  const iat = Math.floor(Date.now() / 1000);
  // Build as plain object — hono/jwt sign expects Record<string, unknown>
  const full: Record<string, unknown> = {
    ...payload,
    typ: "access",
    aud: "edgewarden-api",
    email_verified: payload.email_verified ?? true,
    amr: ["Application"],
    iat,
    exp: iat + expiresIn,
    iss: "edgewarden",
    premium: true,
  };
  return sign(full, secret);
}

export async function verifyJWT(
  token: string,
  secret: string,
): Promise<JWTPayload | null> {
  return verifyJwtClaims(token, secret, JwtPayloadSchema);
}

export async function createRegistrationToken(
  email: string,
  name: string | null,
  secret: string,
) {
  return sign(
    {
      email,
      name,
      typ: "account_registration",
      exp: Math.floor(Date.now() / 1000) + 900,
    },
    await deriveJwtPurposeSecret(secret, "account-registration"),
  );
}

export async function verifyRegistrationToken(token: string, secret: string) {
  return verifyJwtClaims(
    token,
    await deriveJwtPurposeSecret(secret, "account-registration"),
    RegistrationClaimsSchema,
  );
}

export async function createAccountDeletionToken(
  user: { id: string; email: string; security_stamp: string },
  secret: string,
) {
  return sign(
    {
      sub: user.id,
      email: user.email,
      sstamp: user.security_stamp,
      typ: "account_deletion",
      exp: Math.floor(Date.now() / 1000) + 30 * 60,
    },
    await deriveJwtPurposeSecret(secret, "account-deletion"),
  );
}

export async function verifyAccountDeletionToken(
  token: string,
  secret: string,
) {
  return verifyJwtClaims(
    token,
    await deriveJwtPurposeSecret(secret, "account-deletion"),
    AccountDeletionClaimsSchema,
  );
}

export async function createTwoFactorAuthenticatorToken(
  userId: string,
  key: string,
  securityStamp: string,
  secret: string,
): Promise<string> {
  return sign(
    {
      sub: userId,
      key,
      sstamp: securityStamp,
      typ: "two_factor_authenticator",
      exp: Math.floor(Date.now() / 1000) + 600,
    },
    await deriveJwtPurposeSecret(secret, "two-factor-authenticator"),
  );
}

export async function verifyTwoFactorAuthenticatorToken(
  token: string,
  secret: string,
) {
  return verifyJwtClaims(
    token,
    await deriveJwtPurposeSecret(secret, "two-factor-authenticator"),
    TwoFactorAuthenticatorClaimsSchema,
  );
}

export async function createTwoFactorProviderToken(
  userId: string,
  provider: number,
  securityStamp: string,
  secret: string,
): Promise<string> {
  return sign(
    {
      sub: userId,
      provider,
      sstamp: securityStamp,
      typ: "two_factor_provider",
      exp: Math.floor(Date.now() / 1000) + 600,
    },
    await deriveJwtPurposeSecret(secret, "two-factor-provider"),
  );
}

export async function verifyTwoFactorProviderToken(
  token: string,
  secret: string,
) {
  return verifyJwtClaims(
    token,
    await deriveJwtPurposeSecret(secret, "two-factor-provider"),
    TwoFactorProviderClaimsSchema,
  );
}

export function createRefreshToken(): string {
  const bytes = new Uint8Array(LIMITS.auth.refreshTokenRandomBytes);
  crypto.getRandomValues(bytes);
  const base64 = btoa(String.fromCharCode(...bytes));
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** SHA-256 hex hash of a refresh token for safe storage */
export async function hashRefreshToken(token: string): Promise<string> {
  const buf = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token),
  );
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function createRealtimeTicket(
  userId: string,
  securityStamp: string,
  secret: string,
  device?: Pick<JWTPayload, "did" | "dstamp">,
): Promise<string> {
  const claims: RealtimeTicketClaims = {
    sub: userId,
    sstamp: securityStamp,
    ...(device?.did && device.dstamp
      ? { did: device.did, dstamp: device.dstamp }
      : {}),
    typ: "realtime",
    exp: Math.floor(Date.now() / 1000) + 60,
  };
  return sign({ ...claims }, await deriveJwtPurposeSecret(secret, "realtime"));
}

export async function verifyRealtimeTicket(
  token: string,
  secret: string,
): Promise<RealtimeTicketClaims | null> {
  return verifyJwtClaims(
    token,
    await deriveJwtPurposeSecret(secret, "realtime"),
    RealtimeTicketClaimsSchema,
  );
}

export function attachmentSessionDevice(
  session: Pick<JWTPayload, "did" | "dstamp">,
) {
  return session.did && session.dstamp
    ? { identifier: session.did, stamp: session.dstamp }
    : undefined;
}

export async function createAttachmentUploadToken(
  session: Pick<JWTPayload, "sub" | "sstamp" | "did" | "dstamp">,
  cipherId: string,
  attachmentId: string,
  metadata: { fileName: string; key: string; fileSize: number },
  secret: string,
): Promise<string> {
  const payload: AttachmentUploadClaims = {
    userId: session.sub,
    securityStamp: session.sstamp,
    device: attachmentSessionDevice(session),
    cipherId,
    attachmentId,
    ...metadata,
    typ: "attachment_upload",
    exp:
      Math.floor(Date.now() / 1000) + LIMITS.auth.fileDownloadTokenTtlSeconds,
  };
  return sign(
    { ...payload },
    await deriveJwtPurposeSecret(secret, "attachment-upload"),
  );
}

export async function verifyAttachmentUploadToken(
  token: string,
  secret: string,
): Promise<AttachmentUploadClaims | null> {
  return verifyJwtClaims(
    token,
    await deriveJwtPurposeSecret(secret, "attachment-upload"),
    AttachmentUploadClaimsSchema,
  );
}

export async function createAttachmentDownloadToken(
  session: Pick<JWTPayload, "sub" | "sstamp" | "did" | "dstamp">,
  cipherId: string,
  attachmentId: string,
  storageKey: string,
  secret: string,
  access?:
    | { emergencyAccessId: string; emergencyAccessRevision: number }
    | { organizationAdmin: true },
): Promise<string> {
  const payload: AttachmentDownloadClaims = {
    userId: session.sub,
    securityStamp: session.sstamp,
    device: attachmentSessionDevice(session),
    cipherId,
    attachmentId,
    storageKey,
    ...access,
    typ: "attachment_download",
    exp:
      Math.floor(Date.now() / 1000) + LIMITS.auth.fileDownloadTokenTtlSeconds,
  };
  return sign(
    { ...payload },
    await deriveJwtPurposeSecret(secret, "attachment-download"),
  );
}

export async function verifyAttachmentDownloadToken(
  token: string,
  secret: string,
): Promise<AttachmentDownloadClaims | null> {
  return verifyJwtClaims(
    token,
    await deriveJwtPurposeSecret(secret, "attachment-download"),
    AttachmentDownloadClaimsSchema,
  );
}

export async function createSendFileDownloadToken(
  sendId: string,
  fileId: string,
  storageKey: string,
  secret: string,
  policy?: string,
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const payload: SendFileDownloadClaims = {
    sendId,
    fileId,
    storageKey,
    policy,
    jti: createRefreshToken(),
    exp: now + LIMITS.auth.fileDownloadTokenTtlSeconds,
  };
  return sign(
    { ...payload },
    await deriveJwtPurposeSecret(secret, "send-file-download"),
  );
}

export async function verifySendFileDownloadToken(
  token: string,
  secret: string,
): Promise<SendFileDownloadClaims | null> {
  return verifyJwtClaims(
    token,
    await deriveJwtPurposeSecret(secret, "send-file-download"),
    SendFileDownloadClaimsSchema,
  );
}

export async function createSendAccessToken(
  sendId: string,
  secret: string,
  policy?: string,
  email?: string,
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const payload: SendAccessTokenClaims = {
    sub: sendId,
    typ: "send_access",
    policy,
    send_id: sendId,
    send_email: email,
    type: "Send",
    iat: now,
    exp: now + LIMITS.auth.sendAccessTokenTtlSeconds,
  };
  return sign(
    { ...payload },
    await deriveJwtPurposeSecret(secret, "send-access"),
  );
}

export async function verifySendAccessToken(
  token: string,
  secret: string,
): Promise<SendAccessTokenClaims | null> {
  return verifyJwtClaims(
    token,
    await deriveJwtPurposeSecret(secret, "send-access"),
    SendAccessTokenClaimsSchema,
  );
}
