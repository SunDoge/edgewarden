import { CipherWithIdSchema } from "@edgewarden/shared";
import * as v from "valibot";

const key = v.pipe(v.string(), v.minLength(1));
const hash = v.pipe(key, v.maxLength(4096));
const id = v.pipe(key, v.maxLength(100));
const keyId = v.pipe(v.string(), v.toLowerCase(), v.regex(/^[0-9a-f]{32}$/));
const encryptedV2 = v.pipe(key, v.regex(/^7\.[A-Za-z0-9+/=_-]+$/));
export const V2UpgradeTokenSchema = v.object({
  wrappedUserKey1: v.pipe(encryptedV2, v.maxLength(4096)),
  wrappedUserKey2: v.pipe(
    key,
    v.maxLength(4096),
    v.regex(/^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/),
  ),
});

export type V2UpgradeToken = v.InferOutput<typeof V2UpgradeTokenSchema>;
const rewrappedKey = v.object({ id, key });
const credentialKeys = {
  encryptedUserKey: key,
  encryptedPublicKey: key,
};
const commonUnlockEntries = {
  emergencyAccessUnlockData: v.array(v.object({ id, keyEncrypted: key })),
  organizationAccountRecoveryUnlockData: v.array(v.unknown()),
  deviceKeyUnlockData: v.array(v.object({ deviceId: id, ...credentialKeys })),
  passkeyUnlockData: v.array(v.object({ id, ...credentialKeys })),
  v2UpgradeToken: v.nullish(V2UpgradeTokenSchema),
};
const accountData = v.object({
  ciphers: v.array(CipherWithIdSchema),
  folders: v.array(v.object({ id: v.nullable(id), name: key })),
  sends: v.array(rewrappedKey),
});
const securityState = v.object({
  securityState: v.pipe(key, v.maxLength(10_000)),
  securityVersion: v.pipe(
    v.number(),
    v.integer(),
    v.minValue(0),
    v.maxValue(2_147_483_647),
  ),
});
const signatureKeyPair = v.object({
  signatureAlgorithm: v.picklist(["ed25519", "mldsa44"]),
  wrappedSigningKey: encryptedV2,
  verifyingKey: key,
});
export const V2AccountCryptoStateSchema = v.object({
  publicKeyEncryptionKeyPair: v.object({
    wrappedPrivateKey: encryptedV2,
    publicKey: key,
    signedPublicKey: key,
  }),
  securityState,
  signatureKeyPair,
});

// V1 Web Vault clients also send the flattened RSA pair. SDK clients use the nested pair.
export const OfficialPasswordRotationSchema = v.object({
  snapshotToken: v.optional(v.pipe(key, v.maxLength(128))),
  oldMasterKeyAuthenticationHash: hash,
  oldUserKeyId: v.nullish(keyId),
  newUserKeyId: v.nullish(keyId),
  accountUnlockData: v.object({
    ...commonUnlockEntries,
    masterPasswordUnlockData: v.object({
      kdfType: v.picklist([0, 1]),
      kdfIterations: v.pipe(v.number(), v.integer()),
      kdfMemory: v.nullish(v.pipe(v.number(), v.integer())),
      kdfParallelism: v.nullish(v.pipe(v.number(), v.integer())),
      email: v.nullish(v.string()),
      masterPasswordSalt: v.nullish(v.string()),
      masterKeyAuthenticationHash: hash,
      masterKeyEncryptedUserKey: key,
      masterPasswordHint: v.nullish(v.pipe(v.string(), v.maxLength(1000))),
      containedKeyId: v.nullish(keyId),
    }),
  }),
  accountKeys: v.union([
    V2AccountCryptoStateSchema,
    v.object({
      userKeyEncryptedAccountPrivateKey: v.nullish(key),
      accountPublicKey: v.nullish(key),
      publicKeyEncryptionKeyPair: v.nullish(
        v.object({
          wrappedPrivateKey: key,
          publicKey: key,
          signedPublicKey: v.nullish(v.never()),
        }),
      ),
      signatureKeyPair: v.nullish(v.never()),
      securityState: v.nullish(v.never()),
    }),
  ]),
  accountData,
});

export const OfficialIndependentRotationSchema = v.object({
  oldUserKeyId: v.nullish(keyId),
  newUserKeyId: keyId,
  wrappedAccountCryptographicState: V2AccountCryptoStateSchema,
  unlockData: v.object(commonUnlockEntries),
  unlockMethodData: v.object({
    unlockMethod: v.literal(1),
    masterPasswordUnlockData: v.object({
      kdf: v.object({
        kdfType: v.picklist([0, 1]),
        iterations: v.pipe(v.number(), v.integer()),
        memory: v.nullish(v.pipe(v.number(), v.integer())),
        parallelism: v.nullish(v.pipe(v.number(), v.integer())),
      }),
      masterKeyWrappedUserKey: key,
      salt: v.pipe(key, v.maxLength(256)),
      containedKeyId: v.nullish(keyId),
    }),
    keyConnectorKeyWrappedUserKey: v.nullish(v.never()),
  }),
  accountData,
});

export type OfficialPasswordRotation = v.InferOutput<
  typeof OfficialPasswordRotationSchema
>;
export type V2RotationKeys = v.InferOutput<typeof V2AccountCryptoStateSchema>;
