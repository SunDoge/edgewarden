import { RegisterSchema } from "@edgewarden/shared";
import * as v from "valibot";
import { V2AccountCryptoStateSchema } from "./account-key-rotation";

const email = v.pipe(
  v.string(),
  v.trim(),
  v.maxLength(254),
  v.email(),
  v.toLowerCase(),
);
const name = v.nullish(v.pipe(v.string(), v.trim(), v.maxLength(100)));
const token = v.nullish(v.pipe(v.string(), v.minLength(1), v.maxLength(4096)));
const text = v.pipe(v.string(), v.minLength(1), v.maxLength(16_384));
const salt = v.pipe(v.string(), v.minLength(1), v.maxLength(256));
const number = v.pipe(v.number(), v.integer(), v.minValue(1));
const kdfType = v.picklist([0, 1]);
const kdf = v.object({
  kdfType,
  iterations: number,
  memory: v.nullish(number),
  parallelism: v.nullish(number),
});

export const WebRegistrationSchema = v.pipe(
  v.object({
    ...RegisterSchema.entries,
    v2: v.optional(
      v.object({
        userKeyId: v.pipe(v.string(), v.regex(/^[0-9a-f]{32}$/)),
        accountKeys: V2AccountCryptoStateSchema,
      }),
    ),
  }),
  v.check(
    (body) => !body.v2 || (!body.keys && isPasswordWrappedV2Key(body.key)),
    "Invalid V2 account key data.",
  ),
);

export type WebRegistrationInput = v.InferOutput<typeof WebRegistrationSchema>;

export function isPasswordWrappedV2Key(key: string) {
  return /^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/.test(key);
}

export const RegistrationStartSchema = v.object({ email, name });

export const RegistrationVerificationClickedSchema = v.object({
  email,
  emailVerificationToken: text,
});

export const RegistrationFinishSchema = v.object({
  email,
  masterPasswordHint: v.nullish(v.pipe(v.string(), v.maxLength(1000))),
  captchaResponse: v.nullish(v.pipe(v.string(), v.maxLength(2048))),
  emailVerificationToken: token,
  orgInviteToken: token,
  organizationUserId: v.nullish(v.pipe(v.string(), v.uuid())),
  acceptEmergencyAccessInviteToken: token,
  acceptEmergencyAccessId: v.nullish(v.pipe(v.string(), v.uuid())),
  masterPasswordAuthentication: v.nullish(
    v.object({
      kdf,
      salt,
      masterPasswordAuthenticationHash: text,
    }),
  ),
  masterPasswordUnlock: v.nullish(
    v.object({
      kdf,
      salt,
      masterKeyWrappedUserKey: text,
      containedKeyId: v.nullish(v.pipe(v.string(), v.regex(/^[0-9a-f]{32}$/))),
    }),
  ),
  masterPasswordHash: v.nullish(text),
  userSymmetricKey: v.nullish(text),
  userAsymmetricKeys: v.nullish(
    v.object({ publicKey: text, encryptedPrivateKey: text }),
  ),
  kdf: v.nullish(kdfType),
  kdfIterations: v.nullish(number),
  kdfMemory: v.nullish(number),
  kdfParallelism: v.nullish(number),
  accountKeys: v.nullish(
    v.union([
      V2AccountCryptoStateSchema,
      v.object({
        accountPublicKey: v.nullish(text),
        userKeyEncryptedAccountPrivateKey: v.nullish(text),
        publicKeyEncryptionKeyPair: v.nullish(
          v.object({
            publicKey: text,
            wrappedPrivateKey: text,
            signedPublicKey: v.nullish(v.never()),
          }),
        ),
        signatureKeyPair: v.nullish(v.never()),
        securityState: v.nullish(v.never()),
      }),
    ]),
  ),
});
