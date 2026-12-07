import { describe, expect, it } from "vitest";
import vector from "./vault-v2-crypto.fixture.json";
import { unlockPasswordWrappedVaultKey } from "./vault-v2-crypto";
import {
  buildAccountPasskeyPrfKeySetFromPrfKey,
  unlockVaultKeyWithAccountPasskeyPrf,
} from "./passkeys";

describe("account passkey PRF key wrapping", () => {
  it("round-trips the vault key through the passkey key set", async () => {
    const prfKey = crypto.getRandomValues(new Uint8Array(64));
    const enc = crypto.getRandomValues(new Uint8Array(32));
    const mac = crypto.getRandomValues(new Uint8Array(32));
    const keySet = await buildAccountPasskeyPrfKeySetFromPrfKey(prfKey, {
      algorithm: "legacy",
      encKey: enc,
      macKey: mac,
    });
    const unlocked = await unlockVaultKeyWithAccountPasskeyPrf(prfKey, keySet);
    expect(unlocked).toEqual({ algorithm: "legacy", encKey: enc, macKey: mac });
  });

  it("rejects a different PRF output", async () => {
    const prfKey = crypto.getRandomValues(new Uint8Array(64));
    const keySet = await buildAccountPasskeyPrfKeySetFromPrfKey(prfKey, {
      algorithm: "legacy",
      encKey: crypto.getRandomValues(new Uint8Array(32)),
      macKey: crypto.getRandomValues(new Uint8Array(32)),
    });
    await expect(
      unlockVaultKeyWithAccountPasskeyPrf(
        crypto.getRandomValues(new Uint8Array(64)),
        keySet,
      ),
    ).rejects.toThrow();
  });

  it("enrolls a PRF credential for a V2 vault without truncating the account key", async () => {
    const prfKey = crypto.getRandomValues(new Uint8Array(64));
    const key = await unlockPasswordWrappedVaultKey(
      vector.wrappedV2Key,
      Uint8Array.from(vector.masterKeyBytes).buffer,
    );
    const keySet = await buildAccountPasskeyPrfKeySetFromPrfKey(prfKey, key);
    expect(keySet.encryptedUserKey).toMatch(/^4\./);
    expect(keySet.encryptedPublicKey).toMatch(/^7\./);
    expect(keySet.encryptedPrivateKey).toMatch(/^2\./);
    await expect(
      unlockVaultKeyWithAccountPasskeyPrf(prfKey, keySet),
    ).resolves.toEqual(key);
  });
});
