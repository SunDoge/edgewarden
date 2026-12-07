import { safeParseJsonWithSchema } from "@edgewarden/shared";
import type { Selectable } from "kysely";
import { V2UpgradeTokenSchema } from "../schemas/account-key-rotation";
import type { Users } from "../types/db";

type UserUnlock = Pick<
  Selectable<Users>,
  | "email"
  | "key"
  | "kdf_type"
  | "kdf_iterations"
  | "kdf_memory"
  | "kdf_parallelism"
  | "master_password_salt"
  | "user_key_id"
>;

type AccountKeyFields = Pick<
  Selectable<Users>,
  | "private_key"
  | "public_key"
  | "signed_public_key"
  | "security_state"
  | "security_version"
  | "wrapped_signing_key"
  | "verifying_key"
>;

export function usesV2AccountEncryption(
  user: Pick<Selectable<Users>, "private_key">,
): boolean {
  return user.private_key?.startsWith("7.") ?? false;
}

export function matchesAccountCiphertextFormat(
  user: Pick<Selectable<Users>, "private_key">,
  ciphertext: string,
): boolean {
  return !usesV2AccountEncryption(user) || ciphertext.startsWith("7.");
}

export function buildAccountKeys(
  user: AccountKeyFields,
): Record<string, unknown> | null {
  if (!user.private_key) return null;
  return {
    publicKeyEncryptionKeyPair: {
      wrappedPrivateKey: user.private_key,
      publicKey: user.public_key ?? "",
      signedPublicKey: user.signed_public_key,
      object: "publicKeyEncryptionKeyPair",
    },
    securityState:
      user.security_state && user.security_version !== null
        ? {
            securityState: user.security_state,
            securityVersion: user.security_version,
          }
        : null,
    signatureKeyPair:
      user.wrapped_signing_key && user.verifying_key
        ? {
            wrappedSigningKey: user.wrapped_signing_key,
            verifyingKey: user.verifying_key,
            object: "signatureKeyPair",
          }
        : null,
    object: "privateKeys",
  };
}

export function buildUserDecryptionOptions(
  user: UserUnlock,
  webAuthnPrfOption: unknown = null,
): Record<string, unknown> {
  return {
    HasMasterPassword: true,
    Object: "userDecryptionOptions",
    MasterPasswordUnlock: {
      Kdf: {
        KdfType: user.kdf_type,
        Iterations: user.kdf_iterations,
        Memory: user.kdf_memory ?? null,
        Parallelism: user.kdf_parallelism ?? null,
      },
      MasterKeyEncryptedUserKey: user.key,
      MasterKeyWrappedUserKey: user.key,
      ContainedKeyId: user.user_key_id,
      Salt: user.master_password_salt ?? user.email.toLowerCase(),
      Object: "masterPasswordUnlock",
    },
    TrustedDeviceOption: null,
    KeyConnectorOption: null,
    WebAuthnPrfOption: webAuthnPrfOption,
  };
}

/** Android's Kotlin sync model uses a separate camelCase wire contract. */
export function buildUserDecryptionCompat(
  user: UserUnlock & Pick<Selectable<Users>, "v2_upgrade_token">,
  webAuthnPrfOptions: readonly unknown[] = [],
): Record<string, unknown> {
  const v2UpgradeToken = user.v2_upgrade_token
    ? safeParseJsonWithSchema(user.v2_upgrade_token, V2UpgradeTokenSchema)
    : null;
  return {
    userKeyId: user.user_key_id,
    masterPasswordUnlock: {
      kdf: {
        kdfType: user.kdf_type,
        iterations: user.kdf_iterations,
        memory: user.kdf_memory ?? null,
        parallelism: user.kdf_parallelism ?? null,
      },
      masterKeyWrappedUserKey: user.key,
      masterKeyEncryptedUserKey: user.key,
      containedKeyId: user.user_key_id,
      salt: user.master_password_salt ?? user.email.toLowerCase(),
    },
    ...(webAuthnPrfOptions.length ? { webAuthnPrfOptions } : {}),
    ...(v2UpgradeToken ? { v2UpgradeToken } : {}),
  };
}
