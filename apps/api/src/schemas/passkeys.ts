import * as v from "valibot";

const optionalSecretFields = {
  masterPasswordHash: v.optional(v.string()),
  MasterPasswordHash: v.optional(v.string()),
  master_password_hash: v.optional(v.string()),
  secret: v.optional(v.string()),
  password: v.optional(v.string()),
  otp: v.optional(v.pipe(v.string(), v.regex(/^\d{6}$/))),
  OTP: v.optional(v.pipe(v.string(), v.regex(/^\d{6}$/))),
};

const rawPasskeySecret = v.object(optionalSecretFields);
type RawPasskeySecret = v.InferOutput<typeof rawPasskeySecret>;

function normalizePasskeySecret(body: RawPasskeySecret) {
  return {
    masterPasswordHash: (
      body.masterPasswordHash ??
      body.MasterPasswordHash ??
      body.master_password_hash ??
      body.secret ??
      body.password
    )?.trim(),
    otp: body.otp ?? body.OTP,
  };
}

const requiredPasskeySecret =
  "A master password hash or verification code is required.";

export const PasskeySecretSchema = v.pipe(
  rawPasskeySecret,
  v.transform(normalizePasskeySecret),
  v.check(
    (body) => Boolean(body.masterPasswordHash || body.otp),
    requiredPasskeySecret,
  ),
);

export const PasskeyAssertionOptionsSchema = v.pipe(
  v.object({
    ...optionalSecretFields,
    credentialId: v.optional(v.string()),
    id: v.optional(v.string()),
  }),
  v.transform((body) => ({
    ...normalizePasskeySecret(body),
    credentialId: (body.credentialId ?? body.id)?.trim(),
  })),
  v.check(
    (body) => Boolean(body.masterPasswordHash || body.otp),
    requiredPasskeySecret,
  ),
);

const passkeyKeySet = {
  encryptedUserKey: v.optional(v.string()),
  encryptedPublicKey: v.optional(v.string()),
  encryptedPrivateKey: v.optional(v.string()),
};

export const PasskeyRegistrationSchema = v.looseObject({
  token: v.pipe(v.string(), v.minLength(1)),
  deviceResponse: v.unknown(),
  name: v.optional(v.string()),
  supportsPrf: v.optional(v.boolean()),
  ...passkeyKeySet,
});

export const PasskeyEncryptionSchema = v.pipe(
  v.looseObject({
    token: v.pipe(v.string(), v.minLength(1)),
    deviceResponse: v.unknown(),
    ...passkeyKeySet,
  }),
  v.check(
    (body) =>
      Boolean(
        body.encryptedUserKey &&
          body.encryptedPublicKey &&
          body.encryptedPrivateKey,
      ),
    "Encrypted passkey key set is required",
  ),
);

export const TwoFactorPasskeyRegistrationSchema = v.looseObject({
  id: v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(4)),
  userVerificationToken: v.pipe(v.string(), v.minLength(1)),
  token: v.pipe(v.string(), v.minLength(1)),
  deviceResponse: v.unknown(),
  name: v.optional(v.string()),
});

export const TwoFactorPasskeyChallengeSchema = v.object({
  userVerificationToken: v.pipe(v.string(), v.minLength(1)),
});

export const TwoFactorPasskeyDeleteSchema = v.object({
  id: v.pipe(v.number(), v.integer(), v.minValue(0)),
  userVerificationToken: v.pipe(v.string(), v.minLength(1)),
});

export const TwoFactorPasskeyDeleteAllSchema = v.object({
  userVerificationToken: v.pipe(v.string(), v.minLength(1)),
});
