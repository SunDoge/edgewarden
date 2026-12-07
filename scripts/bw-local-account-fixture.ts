import assert from "node:assert/strict";
import {
  deriveMasterKey,
  deriveMasterPasswordHash,
  type MasterPasswordKdf,
} from "../apps/web/src/lib/services/crypto.ts";
import { createV2RegistrationKeys } from "../apps/web/src/lib/services/v2-account-registration.ts";
import {
  unlockPasswordWrappedVaultKey,
  type VaultSymmetricKey,
} from "../apps/web/src/lib/services/vault-v2-crypto.ts";

export type LocalAccountFixture = {
  server: string;
  email: string;
  password: string;
};
export type LocalAccount =
  | { masterPasswordHash: string; vaultKey: Uint8Array }
  | { bootstrapSecret: string; kdf?: MasterPasswordKdf };

async function registerV2Account(
  { server, email, password }: LocalAccountFixture,
  bootstrapSecret: string,
  kdf: MasterPasswordKdf = { kdf: 0, kdfIterations: 600_000 },
): Promise<{ masterPasswordHash: string; vaultKey: VaultSymmetricKey }> {
  const masterKey = await deriveMasterKey(password, email, kdf);
  const masterPasswordHash = await deriveMasterPasswordHash(
    masterKey,
    password,
  );
  const registration = await createV2RegistrationKeys(masterKey);
  const response = await fetch(
    new URL("/api/edgewarden/accounts/register", server),
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ...registration,
        email,
        masterPasswordHash,
        adminPassword: bootstrapSecret,
        ...kdf,
      }),
    },
  );
  assert.equal(
    response.status,
    204,
    "Could not register the V2 compatibility fixture",
  );
  const vaultKey = await unlockPasswordWrappedVaultKey(
    registration.key,
    masterKey,
  );
  assert(vaultKey.algorithm !== "legacy");
  return { masterPasswordHash, vaultKey };
}

export async function openLocalAccount(
  fixture: LocalAccountFixture,
  account: LocalAccount,
): Promise<{ masterPasswordHash: string; vaultKey: VaultSymmetricKey }> {
  if ("bootstrapSecret" in account) {
    return registerV2Account(fixture, account.bootstrapSecret, account.kdf);
  }
  return {
    masterPasswordHash: account.masterPasswordHash,
    vaultKey: {
      algorithm: "legacy",
      encKey: account.vaultKey.slice(0, 32),
      macKey: account.vaultKey.slice(32),
    },
  };
}
