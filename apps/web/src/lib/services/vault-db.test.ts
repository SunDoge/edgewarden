import "fake-indexeddb/auto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  clearVaultSnapshot,
  clearAllVaultSnapshots,
  db,
  loadVaultSnapshot,
  saveVaultSnapshot,
  saveValidatedVaultSnapshot,
  updateVaultSnapshotResource,
} from "./vault-db";

function snapshot(accountId: string) {
  return {
    profile: {
      id: accountId,
      email: `${accountId}@example.com`,
      key: "2.encrypted-profile-key",
      kdfIterations: 600_000,
    } as any,
    ciphers: [
      { id: `${accountId}-cipher`, name: "2.encrypted-cipher-name" },
    ] as any,
    folders: [
      { id: `${accountId}-folder`, name: "2.encrypted-folder-name" },
    ] as any,
    collections: [
      {
        id: `${accountId}-collection`,
        organizationId: `${accountId}-org`,
        name: "2.encrypted-collection-name",
        readOnly: false,
        hidePasswords: false,
        creationDate: "2026-01-01T00:00:00Z",
        revisionDate: "2026-01-01T00:00:00Z",
        object: "collectionDetails" as const,
      },
    ],
    sends: [
      {
        id: `${accountId}-send`,
        name: "2.encrypted-send-name",
        key: "2.encrypted-send-key",
      },
    ],
  };
}

describe("encrypted vault cache", () => {
  beforeEach(async () => {
    await db.delete();
    await db.open();
  });
  afterEach(async () => {
    await db.delete();
  });

  it("isolates snapshots by account while loading the active account", async () => {
    await saveVaultSnapshot(snapshot("first"));
    await saveVaultSnapshot(snapshot("second"));
    expect(await db.vaultByAccount.count()).toBe(2);
    expect(await loadVaultSnapshot(undefined)).toBeUndefined();
    expect((await loadVaultSnapshot("first"))?.accountId).toBe("first");
    await clearVaultSnapshot("first");
    expect(await loadVaultSnapshot("first")).toBeUndefined();
    const active = await loadVaultSnapshot("second");
    expect(active?.accountId).toBe("second");
    expect(active?.ciphers[0]?.name).toBe("2.encrypted-cipher-name");
    expect(active?.sends[0]?.name).toBe("2.encrypted-send-name");
  });

  it("removes every account snapshot on full logout", async () => {
    await saveVaultSnapshot(snapshot("first"));
    await saveVaultSnapshot(snapshot("second"));
    await db.table("vault").put({ id: 1, ...snapshot("legacy"), syncedAt: 1 });
    await clearAllVaultSnapshots();
    expect(await db.vaultByAccount.count()).toBe(0);
    expect(await db.table("vault").count()).toBe(0);
    expect(await loadVaultSnapshot("account")).toBeUndefined();
  });

  it("does not overwrite the last good snapshot after validation fails", async () => {
    await saveVaultSnapshot(snapshot("account"));
    const invalid = snapshot("account");
    invalid.ciphers[0].name = "corrupted-ciphertext";

    expect(await saveValidatedVaultSnapshot(invalid, false)).toBe(false);
    expect((await loadVaultSnapshot("account"))?.ciphers[0]?.name).toBe(
      "2.encrypted-cipher-name",
    );
  });

  it("updates one encrypted resource without replacing the rest of the snapshot", async () => {
    await saveVaultSnapshot(snapshot("account"));
    expect(
      await updateVaultSnapshotResource(
        "account",
        "cipher",
        "upsert",
        "account-cipher",
        { id: "account-cipher", name: "2.updated-name" } as any,
      ),
    ).toBe(true);
    expect((await loadVaultSnapshot("account"))?.ciphers[0]?.name).toBe(
      "2.updated-name",
    );
    expect((await loadVaultSnapshot("account"))?.folders).toHaveLength(1);

    expect(
      await updateVaultSnapshotResource(
        "account",
        "send",
        "delete",
        "account-send",
      ),
    ).toBe(true);
    expect((await loadVaultSnapshot("account"))?.sends).toEqual([]);
  });
});
