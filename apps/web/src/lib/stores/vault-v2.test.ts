import "fake-indexeddb/auto";
import type { CipherResponse, SyncResponse } from "@edgewarden/shared";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { syncVault } from "#lib/services/api-vault.ts";
import vector from "#lib/services/vault-v2-crypto.fixture.json";
import {
  clearAllVaultSnapshots,
  loadVaultSnapshot,
} from "#lib/services/vault-db.ts";
import {
  lock,
  prepareVaultNavigation,
  setMasterKey,
  setVaultUnlockKey,
  syncVaultData,
  unlock,
  vault,
  verifyVaultMasterPassword,
} from "./vault.svelte";
import { unlockPasswordWrappedVaultKey } from "#lib/services/vault-v2-crypto.ts";

vi.mock("#lib/services/web-accounts.ts", () => ({
  currentAccountId: () => "test-account",
}));
vi.mock("#lib/services/api-vault.ts", () => ({ syncVault: vi.fn() }));

const masterKey = Uint8Array.from(vector.masterKeyBytes).buffer;
const cipher = {
  id: "test-item",
  name: null,
  type: 2,
  key: vector.itemKey,
  data: vector.itemData,
  organizationId: null,
  attachments: null,
} as CipherResponse;
const v2: SyncResponse = {
  object: "sync",
  profile: {
    id: "test-account",
    name: null,
    email: vector.email,
    emailVerified: true,
    premium: true,
    key: vector.wrappedV2Key,
    privateKey: vector.privateKey,
    publicKey: null,
    organizations: [],
    kdf: 0,
    kdfIterations: 600_000,
    kdfMemory: null,
    kdfParallelism: null,
    twoFactorEnabled: false,
    role: "member",
    object: "profile",
  },
  userDecryption: {
    userKeyId: vector.userKeyId,
    v2UpgradeToken: vector.upgradeToken,
  },
  ciphers: [cipher],
  folders: [
    {
      id: "test-folder",
      name: vector.folderName,
      revisionDate: "2026-12-01T00:00:00Z",
      object: "folder",
    },
  ],
  collections: [],
  sends: [vector.send],
  policies: [],
};

describe("V2 vault sessions", () => {
  beforeEach(async () => {
    lock();
    await clearAllVaultSnapshots();
    vi.mocked(syncVault).mockReset();
  });
  afterEach(() => lock());

  it("validates a device or passkey unlock key against the account before opening the vault", async () => {
    const key = await unlockPasswordWrappedVaultKey(
      vector.wrappedV2Key,
      masterKey,
    );
    if (key.algorithm === "legacy") throw new Error("Expected a V2 test key");
    vi.mocked(syncVault).mockResolvedValue({ data: v2, revision: 4 });
    setVaultUnlockKey({ ...key, bytes: new Uint8Array(32) });
    await expect(prepareVaultNavigation()).rejects.toThrow();
    expect(vault.isUnlocked).toBe(false);
    setVaultUnlockKey(key);
    await prepareVaultNavigation();
    await syncVaultData();
    expect(vault.ciphers[0].name).toBe("V2 upgrade test");
  });

  it("unlocks during login and reads the encrypted snapshot again offline", async () => {
    vi.mocked(syncVault).mockResolvedValueOnce({ data: v2, revision: 1 });
    setMasterKey(masterKey);
    await prepareVaultNavigation();
    await syncVaultData();
    expect(vault.isUnlocked).toBe(true);
    expect(vault.usesV2Encryption).toBe(true);
    expect(vault.symEncKey).toBeNull();
    expect(vault.ciphers[0].notes).toBe(
      "Retain this encrypted note through V2 upgrade",
    );
    expect(vault.folders[0].name).toBe("V2 migration folder");
    expect(vault.sends[0].name).toBe("V2 migration Send");
    expect(vault.sends[0].text?.text).toBe("V2 Send contents");
    const saved = await loadVaultSnapshot("test-account");
    expect(saved?.ciphers[0].data).toBe(vector.itemData);
    expect(saved?.folders[0].name).toBe(vector.folderName);

    lock();
    expect(vault.isUnlocked).toBe(false);
    expect(vault.ciphers).toEqual([]);
    await expect(unlock("wrong password")).rejects.toThrow();
    expect(vault.isUnlocked).toBe(false);
    vi.mocked(syncVault).mockRejectedValueOnce(new TypeError("offline"));
    await unlock(vector.password);
    expect(vault.isOffline).toBe(true);
    expect(vault.ciphers[0].name).toBe("V2 upgrade test");
    await expect(
      verifyVaultMasterPassword("incorrect master password"),
    ).resolves.toBe(false);
    await expect(verifyVaultMasterPassword(vector.password)).resolves.toBe(
      true,
    );
    expect(vault.ciphers[0].name).toBe("V2 upgrade test");
    lock();
    await expect(verifyVaultMasterPassword(vector.password)).resolves.toBe(
      false,
    );
  });

  it("uses the encrypted migration token to upgrade an already unlocked V1 session", async () => {
    const legacy = await unlockPasswordWrappedVaultKey(
      vector.wrappedLegacyKey,
      masterKey,
    );
    if (legacy.algorithm !== "legacy")
      throw new Error("Expected a V1 test key");
    setVaultUnlockKey(legacy);
    vi.mocked(syncVault).mockResolvedValueOnce({ data: v2, revision: 2 });
    await syncVaultData();
    expect(vault.usesV2Encryption).toBe(true);
    expect(vault.ciphers[0].name).toBe("V2 upgrade test");
    expect((await loadVaultSnapshot("test-account"))?.profile.key).toBe(
      vector.wrappedV2Key,
    );
  });

  it("rejects inconsistent V2 key metadata before unlocking or overwriting the cache", async () => {
    vi.mocked(syncVault).mockResolvedValueOnce({
      data: { ...v2, userDecryption: { userKeyId: "0".repeat(32) } },
      revision: 3,
    });
    setMasterKey(masterKey);
    await expect(prepareVaultNavigation()).rejects.toThrow("key ID mismatch");
    expect(vault.isUnlocked).toBe(false);
    expect(await loadVaultSnapshot("test-account")).toBeUndefined();
  });
});
