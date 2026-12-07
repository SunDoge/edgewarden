import {
  decodeAccountUserKey,
  decryptAccountKeyEnvelope,
  openAccountPrivateKey,
} from "./account-key-rsa.ts";
import { deriveMasterKey, deriveMasterPasswordHash } from "./crypto.ts";
import type { MasterPasswordKdf } from "./crypto";
import type { VaultSymmetricKey } from "./vault-v2-crypto";

export async function openEmergencyAccessKey(
  keyEncrypted: string,
  encryptedPrivateKey: string,
  accountKey: VaultSymmetricKey,
): Promise<VaultSymmetricKey> {
  const privateKey = await openAccountPrivateKey(
    encryptedPrivateKey,
    accountKey,
  );
  const bytes = await decryptAccountKeyEnvelope(privateKey, keyEncrypted);
  try {
    return await decodeAccountUserKey(bytes);
  } finally {
    bytes.fill(0);
  }
}

export async function prepareEmergencyAccessPassword(
  password: string,
  takeover: MasterPasswordKdf & { kdf: 0 | 1; salt: string },
  grantorKey: VaultSymmetricKey,
) {
  const { vaultCoseKeyId, wrapVaultKeyForPassword } = await import(
    "./vault-v2-crypto.ts"
  );
  const { salt } = takeover;
  const kdf = {
    kdfType: takeover.kdf,
    iterations: takeover.kdfIterations,
    memory: takeover.kdfMemory,
    parallelism: takeover.kdfParallelism,
  };
  const masterKey = await deriveMasterKey(password, salt, takeover);
  try {
    return {
      authenticationData: {
        kdf,
        salt,
        masterPasswordAuthenticationHash: await deriveMasterPasswordHash(
          masterKey,
          password,
        ),
      },
      unlockData: {
        kdf,
        salt,
        masterKeyWrappedUserKey: await wrapVaultKeyForPassword(
          grantorKey,
          masterKey,
        ),
        containedKeyId:
          grantorKey.algorithm === "legacy" ? null : vaultCoseKeyId(grantorKey),
      },
    };
  } finally {
    new Uint8Array(masterKey).fill(0);
  }
}
