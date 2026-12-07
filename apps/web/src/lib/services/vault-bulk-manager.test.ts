import { expect, test, vi } from "vitest";
import { createVaultBulkManager } from "./vault-bulk-manager.svelte";

const mocks = vi.hoisted(() => ({
  moveCiphersApi: vi.fn(),
  reconcileVaultData: vi.fn(),
}));

vi.mock("./api-vault", () => ({
  moveCiphersApi: mocks.moveCiphersApi,
}));
vi.mock("./vault-cipher-actions", () => ({
  applyVaultBulkAction: vi.fn(),
}));
vi.mock("#lib/stores/vault.svelte.ts", () => ({
  vault: {
    ciphers: [
      { id: "personal" },
      { id: "shared", organizationId: "org", readOnly: true },
      { id: "trashed", deletedDate: "2026-01-01" },
    ],
  },
  reconcileVaultData: mocks.reconcileVaultData,
}));

test("moves visible personal and shared items through one folder request", async () => {
  const manager = createVaultBulkManager({
    duplicateMode: () => "exact",
    clearSelectedItem: vi.fn(),
    confirm: vi.fn(),
  });
  for (const id of ["personal", "shared", "trashed", "missing"])
    manager.toggle(id);
  manager.openMove();
  manager.moveFolderId = "folder";
  await manager.move();

  expect(mocks.moveCiphersApi).toHaveBeenCalledExactlyOnceWith(
    ["personal", "shared"],
    "folder",
  );
  expect(mocks.reconcileVaultData).toHaveBeenCalledOnce();
  expect(manager.moveDialogOpen).toBe(false);
  expect(manager.selectedIds).toEqual({});
});
