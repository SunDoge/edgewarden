export {
  type RegisterInput,
  RegisterSchema,
  type SetKeysInput,
  SetKeysSchema,
  type UpdateProfileInput,
  UpdateProfileSchema,
  type VerifyPasswordInput,
  VerifyPasswordSchema,
} from "@edgewarden/shared";

import * as v from "valibot";
import { V2AccountCryptoStateSchema } from "./account-key-rotation";

const initializationKey = v.nullish(v.pipe(v.string(), v.maxLength(32_768)));
const initializationKeyId = v.nullish(
  v.pipe(v.string(), v.toLowerCase(), v.regex(/^[0-9a-f]{32}$/)),
);

export const AccountKeyInitializationSchema = v.pipe(
  v.object({
    publicKey: initializationKey,
    PublicKey: initializationKey,
    encryptedPrivateKey: initializationKey,
    EncryptedPrivateKey: initializationKey,
    accountKeys: v.nullish(V2AccountCryptoStateSchema),
    AccountKeys: v.nullish(V2AccountCryptoStateSchema),
    userKeyId: initializationKeyId,
    UserKeyId: initializationKeyId,
  }),
  v.transform((body) => ({
    publicKey: body.publicKey ?? body.PublicKey,
    encryptedPrivateKey: body.encryptedPrivateKey ?? body.EncryptedPrivateKey,
    accountKeys: body.accountKeys ?? body.AccountKeys,
    userKeyId: body.userKeyId ?? body.UserKeyId,
  })),
  v.check(
    (body) =>
      !!(
        body.accountKeys ||
        (body.publicKey?.trim() &&
          body.encryptedPrivateKey?.trim() &&
          !body.encryptedPrivateKey.startsWith("7."))
      ),
    "Supply a complete account key pair.",
  ),
);

export const UpdateAvatarSchema = v.object({
  avatarColor: v.nullish(
    v.pipe(v.string(), v.regex(/^#(?:[0-9a-f]{3}|[0-9a-f]{6})$/i)),
    null,
  ),
});

const accountEmail = v.pipe(
  v.string(),
  v.trim(),
  v.maxLength(254),
  v.email(),
  v.toLowerCase(),
);
const accountEmailToken = v.pipe(
  v.string(),
  v.trim(),
  v.minLength(1),
  v.maxLength(512),
);
const emailPasswordHash = v.pipe(v.string(), v.minLength(1), v.maxLength(4096));

const actionOtp = v.optional(v.pipe(v.string(), v.regex(/^\d{6}$/)));
const actionPassword = v.optional(emailPasswordHash);

export const AccountActionVerificationSchema = v.pipe(
  v.object({
    masterPasswordHash: actionPassword,
    MasterPasswordHash: actionPassword,
    secret: actionPassword,
    otp: actionOtp,
    OTP: actionOtp,
  }),
  v.transform((body) => ({
    masterPasswordHash:
      body.masterPasswordHash ?? body.MasterPasswordHash ?? body.secret,
    otp: body.otp ?? body.OTP,
  })),
  v.check(
    (body) => Boolean(body.masterPasswordHash || body.otp),
    "A master password hash or verification code is required.",
  ),
);

export const ChangeEmailTokenSchema = v.object({
  newEmail: accountEmail,
  masterPasswordHash: emailPasswordHash,
});

export const ChangeEmailSchema = v.pipe(
  v.object({
    newEmail: accountEmail,
    masterPasswordHash: emailPasswordHash,
    token: accountEmailToken,
    newMasterPasswordHash: v.nullish(emailPasswordHash),
    key: v.nullish(v.pipe(v.string(), v.minLength(1), v.maxLength(16_384))),
  }),
  v.check(
    (body) => Boolean(body.newMasterPasswordHash) === Boolean(body.key),
    "A new password hash and wrapped user key must be supplied together",
  ),
);

export const VerifyEmailTokenSchema = v.object({
  userId: v.pipe(v.string(), v.uuid()),
  token: accountEmailToken,
});

export const DeleteRecoverSchema = v.object({ email: accountEmail });
export const DeleteRecoverTokenSchema = v.object({
  userId: v.pipe(v.string(), v.uuid()),
  token: v.pipe(v.string(), v.minLength(1), v.maxLength(2048)),
});

// Bitwarden KeyId is exactly 16 bytes encoded as lowercase hexadecimal.
const UserKeyIdSchema = v.pipe(v.string(), v.regex(/^[0-9a-f]{32}$/));

const AccountKdfSchema = v.variant("kdfType", [
  v.object({
    kdfType: v.literal(0),
    iterations: v.pipe(
      v.number(),
      v.integer(),
      v.minValue(600_000),
      v.maxValue(2_000_000),
    ),
    memory: v.nullish(v.null()),
    parallelism: v.nullish(v.null()),
  }),
  v.object({
    kdfType: v.literal(1),
    iterations: v.pipe(v.number(), v.integer(), v.minValue(2), v.maxValue(10)),
    memory: v.pipe(v.number(), v.integer(), v.minValue(15), v.maxValue(1024)),
    parallelism: v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(16)),
  }),
]);

const NonEmptyString = v.pipe(v.string(), v.minLength(1));
const MasterPasswordSalt = v.pipe(v.string(), v.minLength(1), v.maxLength(256));

const MasterPasswordWrappedUserKey = v.pipe(
  v.string(),
  v.maxLength(32_768),
  v.check((value) => {
    const separator = value.indexOf(".");
    const type = separator === -1 ? null : value.slice(0, separator);
    const parts = value.slice(separator + 1).split("|");
    // Accept the legacy unprefixed AES envelope as well as explicit AES
    // formats. The current SDK wraps both V1 and V2 user keys as type 2.
    const expected = type === "0" ? 2 : type === "1" || type === "2" ? 3 : null;
    return (
      (type === null
        ? parts.length === 2 || parts.length === 3
        : parts.length === expected) &&
      parts.every(
        (part) => part.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(part),
      )
    );
  }, "Supply a valid password-wrapped user key."),
);

const CurrentKdfSchema = v.object({
  kdfType: v.picklist([0, 1]),
  iterations: v.pipe(v.number(), v.integer(), v.minValue(1)),
  memory: v.nullish(v.pipe(v.number(), v.integer(), v.minValue(1))),
  parallelism: v.nullish(v.pipe(v.number(), v.integer(), v.minValue(1))),
});

export const ChangePasswordSchema = v.pipe(
  v.object({
    masterPasswordHash: NonEmptyString,
    masterPasswordHint: v.nullish(v.string()),
    newMasterPasswordHash: v.optional(NonEmptyString),
    key: v.optional(NonEmptyString),
    authenticationData: v.optional(
      v.object({
        kdf: CurrentKdfSchema,
        salt: MasterPasswordSalt,
        masterPasswordAuthenticationHash: NonEmptyString,
      }),
    ),
    unlockData: v.optional(
      v.object({
        kdf: CurrentKdfSchema,
        salt: MasterPasswordSalt,
        masterKeyWrappedUserKey: MasterPasswordWrappedUserKey,
        containedKeyId: v.nullish(UserKeyIdSchema),
      }),
    ),
  }),
  v.check(
    ({ authenticationData, unlockData, newMasterPasswordHash, key }) =>
      authenticationData || unlockData
        ? !!(authenticationData && unlockData && !newMasterPasswordHash && !key)
        : !!(newMasterPasswordHash && key),
    "Provide one complete master password change payload.",
  ),
);

export const ChangeKdfSchema = v.object({
  masterPasswordHash: NonEmptyString,
  authenticationData: v.object({
    kdf: AccountKdfSchema,
    salt: MasterPasswordSalt,
    masterPasswordAuthenticationHash: NonEmptyString,
  }),
  unlockData: v.object({
    kdf: AccountKdfSchema,
    salt: MasterPasswordSalt,
    masterKeyWrappedUserKey: MasterPasswordWrappedUserKey,
    containedKeyId: v.nullish(UserKeyIdSchema),
  }),
});

export const SetUserKeyIdSchema = v.pipe(
  v.union([
    v.object({ userKeyId: UserKeyIdSchema }),
    v.object({ UserKeyId: UserKeyIdSchema }),
  ]),
  v.transform((body) =>
    "userKeyId" in body ? body : { userKeyId: body.UserKeyId },
  ),
);

const verifyDevicesSecret = v.pipe(
  v.string(),
  v.minLength(1),
  v.maxLength(4096),
);
export const SetVerifyDevicesSchema = v.pipe(
  v.union([
    v.object({ verifyDevices: v.boolean(), secret: verifyDevicesSecret }),
    v.object({
      verifyDevices: v.boolean(),
      masterPasswordHash: verifyDevicesSecret,
    }),
  ]),
  v.transform((body) => ({
    verifyDevices: body.verifyDevices,
    secret: "secret" in body ? body.secret : body.masterPasswordHash,
  })),
);
