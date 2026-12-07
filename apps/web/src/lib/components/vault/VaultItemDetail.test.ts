// @vitest-environment jsdom
import { CipherType } from "@edgewarden/shared";
import { expect, test, vi } from "vitest";
import { changeLocale } from "#lib/i18n/locale.svelte.ts";
import { createVaultItemManager } from "#lib/services/vault-item-manager.svelte.ts";
import type { VaultCipher } from "#lib/services/vault-types.ts";
import { renderComponent, screen } from "#test/component.ts";
import VaultItemDetail from "./VaultItemDetail.svelte";

const mocks = vi.hoisted(() => ({
  updateCipherPartialApi: vi.fn(),
  archiveCipherApi: vi.fn(),
  unarchiveCipherApi: vi.fn(),
  applyVaultResourceUpdate: vi.fn(),
}));

vi.mock("#lib/services/api-vault.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("#lib/services/api-vault.ts")>()),
  updateCipherPartialApi: mocks.updateCipherPartialApi,
  archiveCipherApi: mocks.archiveCipherApi,
  unarchiveCipherApi: mocks.unarchiveCipherApi,
}));
vi.mock("#lib/stores/vault.svelte.ts", () => ({
  applyVaultResourceUpdate: mocks.applyVaultResourceUpdate,
  getOrganizationKey: vi.fn(),
  getVaultOwnerKey: vi.fn(),
  syncVaultData: vi.fn(),
  vault: { ciphers: [] },
}));

test.each([
  {
    name: "Add to favorites",
    archivedDate: null,
    handler: mocks.updateCipherPartialApi,
    args: ["shared-note", "personal-folder", true],
  },
  {
    name: "Archive",
    archivedDate: null,
    handler: mocks.archiveCipherApi,
    args: ["shared-note"],
  },
  {
    name: "Unarchive",
    archivedDate: "2026-01-01T00:00:00.000Z",
    handler: mocks.unarchiveCipherApi,
    args: ["shared-note"],
  },
])(
  "shows $name on a read-only item",
  async ({ name, archivedDate, handler, args }) => {
    vi.clearAllMocks();
    changeLocale("en");
    const item = {
      id: "shared-note",
      organizationId: "organization",
      folderId: "personal-folder",
      name: "Shared note",
      type: CipherType.SecureNote,
      readOnly: true,
      hidePasswords: true,
      favorite: false,
      archivedDate,
      deletedDate: null,
      attachments: [
        {
          id: "legacy-attachment",
          fileName: "Legacy file.txt",
          size: 20,
          sizeName: "20 Bytes",
          key: null,
          object: "attachment",
          _keys: { enc: new Uint8Array(32), mac: new Uint8Array(32) },
        },
      ],
    } as VaultCipher;
    const manager = createVaultItemManager({
      activeFolder: () => null,
      openDetail: vi.fn(),
      closeDetail: vi.fn(),
    });
    manager.select(item);
    const { user } = renderComponent(VaultItemDetail, {
      item,
      onAttachmentDownload: vi.fn(),
      actions: {
        cloneBusy: false,
        canShare: false,
        onFavorite: manager.toggleFavorite,
        onArchive: manager.toggleArchive,
        onRestore: vi.fn(),
        onEdit: vi.fn(),
        onShare: vi.fn(),
        onCloneToPersonal: vi.fn(),
        onDelete: vi.fn(),
        onAttachmentUpload: vi.fn(),
        onAttachmentUpgrade: vi.fn(),
        onAttachmentDelete: vi.fn(),
      },
    });

    await user.click(screen.getByRole("button", { name }));
    expect(handler).toHaveBeenCalledExactlyOnceWith(...args);
    expect(mocks.applyVaultResourceUpdate).toHaveBeenCalledWith(
      expect.objectContaining({ id: item.id, action: "upsert" }),
    );
    expect(screen.queryByTitle("Edit")).not.toBeInTheDocument();
    expect(screen.queryByTitle("Delete")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", {
        name: "Upgrade encryption for Legacy file.txt",
      }),
    ).not.toBeInTheDocument();
  },
);
