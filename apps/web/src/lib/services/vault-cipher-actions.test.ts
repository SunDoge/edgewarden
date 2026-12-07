import { beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  archiveMany: vi.fn(),
  create: vi.fn(),
  deleteMany: vi.fn(),
  permanentOne: vi.fn(),
  permanentMany: vi.fn(),
  restoreMany: vi.fn(),
  unarchiveMany: vi.fn(),
  update: vi.fn(),
  updateCollections: vi.fn(),
}));
const cipher = vi.hoisted(() => ({
  buildPayload: vi.fn(),
  encrypt: vi.fn(),
  seal: vi.fn(),
}));
const attachments = vi.hoisted(() => ({
  download: vi.fn(),
  upload: vi.fn(),
  upgrade: vi.fn(),
}));

vi.mock("./api-vault", () => ({
  archiveCiphersApi: api.archiveMany,
  createCipherApi: api.create,
  deleteCiphersApi: api.deleteMany,
  hardDeleteCipherApi: api.permanentOne,
  hardDeleteCiphersApi: api.permanentMany,
  restoreCiphersApi: api.restoreMany,
  unarchiveCiphersApi: api.unarchiveMany,
  updateCipherApi: api.update,
  updateCipherCollectionsApi: api.updateCollections,
}));

vi.mock("./cipher-crypto", () => ({
  encryptCipher: cipher.encrypt,
  encryptSealedCipher: cipher.seal,
}));
vi.mock("./cipher-draft", () => ({ buildCipherPayload: cipher.buildPayload }));
vi.mock("./vault-editor", () => ({
  vaultCipherToEditorForm: vi.fn(() => ({
    type: 1,
    name: "Shared",
    notes: "",
    favorite: false,
    loginUsername: "member",
    loginPassword: "secret",
    loginUri: "",
    loginUris: [],
    loginTotp: "",
    cardholderName: "",
    cardNumber: "",
    firstName: "",
    lastName: "",
    identityNumber: "",
    customFields: [],
    extraData: "{}",
  })),
}));
vi.mock("./vault-attachments", () => ({
  downloadVaultAttachment: attachments.download,
  uploadVaultAttachment: attachments.upload,
  upgradeLegacyAttachmentsForSharing: attachments.upgrade,
}));

import {
  applyVaultBulkAction,
  cloneVaultCipherToPersonal,
  saveVaultCipher,
} from "./vault-cipher-actions";
import { decryptBwFileData, encryptBwFileData } from "./crypto";
import { makeV2AccountKey } from "./vault-v2-crypto";

describe("vault cipher actions", () => {
  beforeEach(() => vi.clearAllMocks());

  it("rejects a selection containing read-only organization ciphers", async () => {
    await expect(
      applyVaultBulkAction("delete", [
        { id: "organization-1", organizationId: "org-1", readOnly: true },
      ]),
    ).rejects.toThrow("The selection includes read-only organization items");

    expect(api.deleteMany).not.toHaveBeenCalled();
  });

  it.each([
    ["archive", api.archiveMany],
    ["unarchive", api.unarchiveMany],
  ] as const)("allows %s on read-only shared items", async (action, request) => {
    await applyVaultBulkAction(action, [
      { id: "shared", organizationId: "org", readOnly: true },
    ]);
    expect(request).toHaveBeenCalledExactlyOnceWith(["shared"]);
  });

  it("returns the server acknowledgement for a saved cipher", async () => {
    const encrypted = { type: 1, name: "encrypted" };
    const acknowledgement = {
      id: "cipher-1",
      revisionDate: "2026-08-13T01:00:00.000Z",
    };
    cipher.buildPayload.mockReturnValue({ type: 1, name: "plain" });
    cipher.encrypt.mockResolvedValue(encrypted);
    api.create.mockResolvedValue(acknowledgement);

    await expect(
      saveVaultCipher({
        editor: {
          type: 1,
          name: "plain",
          organizationId: null,
          collectionIds: [],
        } as never,
        selectedItem: null,
        isCreating: true,
        isEditing: false,
        resolveOwnerKey: () => ({
          encKey: new Uint8Array(32),
          macKey: new Uint8Array(32),
        }),
      }),
    ).resolves.toBe(acknowledgement);
    expect(api.create).toHaveBeenCalledWith(encrypted);
  });

  it("keeps protected fields and collection links when editing with hidden-password permission", async () => {
    const key = {
      algorithm: "legacy" as const,
      encKey: new Uint8Array(32),
      macKey: new Uint8Array(32),
    };
    const item = {
      id: "shared-item",
      type: 1,
      organizationId: "org-1",
      collectionIds: ["original-collection"],
      revisionDate: "2026-08-13T00:00:00.000Z",
      data: "sealed-item",
      hidePasswords: true,
      login: { password: "original secret", totp: "original authenticator" },
      fields: [{ type: 1, name: "recovery", value: "original recovery code" }],
    };
    cipher.seal.mockResolvedValue({ key: "wrapped", data: "resealed" });
    api.update.mockResolvedValue({ id: item.id });
    await saveVaultCipher({
      editor: {
        type: 1,
        name: "Renamed shared item",
        notes: "New notes",
        organizationId: "unrelated-org",
        collectionIds: ["unrelated-collection"],
        loginPassword: "edited password",
      } as never,
      selectedItem: item as never,
      isCreating: false,
      isEditing: true,
      resolveOwnerKey: () => key,
      resolveVaultOwnerKey: () => key,
    });
    expect(cipher.seal).toHaveBeenCalledWith(
      expect.objectContaining({
        name: "Renamed shared item",
        notes: "New notes",
        organizationId: "org-1",
        collectionIds: ["original-collection"],
        login: item.login,
        fields: item.fields,
      }),
      key,
      { cipher: item, owner: key },
    );
    expect(api.updateCollections).not.toHaveBeenCalled();
    expect(api.update).toHaveBeenCalledWith(item.id, {
      key: "wrapped",
      data: "resealed",
      lastKnownRevisionDate: item.revisionDate,
    });
  });

  it.each([[false, false], [true, false], [false, true]])(
    "keeps a shared attachment decryptable when an unkeyed item gets its own key (sealed=%s, upgrading=%s)",
    async (sealed, upgrading) => {
      const actual =
        await vi.importActual<typeof import("./cipher-crypto")>(
          "./cipher-crypto",
        );
      cipher.buildPayload.mockReturnValue({ type: 2, name: "Personal note" });
      if (sealed) cipher.seal.mockImplementationOnce(actual.encryptSealedCipher);
      else cipher.encrypt.mockImplementationOnce(actual.encryptCipher);
      const organizationKey = {
        algorithm: "legacy" as const,
        encKey: new Uint8Array(32).fill(1),
        macKey: new Uint8Array(32).fill(2),
      };
      const fileKeys = {
        enc: new Uint8Array(32).fill(3),
        mac: new Uint8Array(32).fill(4),
      };
      const attachment = {
        id: "attachment-id",
        fileName: "Personal file.txt",
        key: "existing-wrapped-key",
        _keys: fileKeys,
      };
      const item = {
        id: "item-id",
        type: 2,
        key: null,
        organizationId: null,
        revisionDate: "2026-12-07T00:00:00.000Z",
        attachments: [attachment],
      };
      const updated = {
        ...item,
        revisionDate: "2026-12-07T00:00:02.000Z",
      };
      if (upgrading) attachments.upgrade.mockResolvedValueOnce(updated);
      const content = new TextEncoder().encode("Attachment file content");
      const personalKey = makeV2AccountKey();
      const encryptedFile = await encryptBwFileData(
        content,
        fileKeys.enc,
        fileKeys.mac,
      );
      await saveVaultCipher({
        editor: {
          organizationId: "organization-id",
          collectionIds: ["collection-id"],
        } as never,
        selectedItem: (upgrading
          ? { ...item, attachments: [{ ...attachment, id: "legacy-id", key: null }] }
          : item) as never,
        isCreating: false,
        isEditing: true,
        resolveOwnerKey: () => organizationKey,
        resolveVaultOwnerKey: sealed
          ? (organizationId) => (organizationId ? organizationKey : personalKey)
          : undefined,
      });
      const [id, transferred] = api.update.mock.calls[0];
      expect(id).toBe(item.id);
      expect(transferred.data != null).toBe(sealed);
      expect(transferred.lastKnownRevisionDate).toBe(
        upgrading ? updated.revisionDate : item.revisionDate,
      );
      expect(attachments.upgrade).toHaveBeenCalledTimes(upgrading ? 1 : 0);
      const payload = {
        ...transferred,
        id,
        attachments: [
          { id: attachment.id, ...transferred.attachments2[attachment.id] },
        ],
      };
      const recipient = await actual.decryptCipher(
        payload,
        organizationKey.encKey,
        organizationKey.macKey,
      );
      const [received] = recipient.attachments ?? [];
      if (!received) throw new Error("Expected a decryptable attachment");
      expect(received.fileName).toBe(attachment.fileName);
      expect(received._keys).toEqual(fileKeys);
      expect(
        await decryptBwFileData(
          encryptedFile,
          received._keys.enc,
          received._keys.mac,
        ),
      ).toEqual(content);
      expect(attachments.download).not.toHaveBeenCalled();
      expect(attachments.upload).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["changed collections", ["collection-b"], 1],
    ["unchanged collections", ["collection-a"], 0],
  ])(
    "edits an organization cipher with %s through the collections endpoint",
    async (_label, collectionIds, expectedCollectionCalls) => {
      const encrypted = { type: 1, name: "encrypted" };
      const acknowledgement = {
        id: "cipher-1",
        revisionDate: "2026-08-13T01:00:00.000Z",
      };
      cipher.buildPayload.mockReturnValue({ type: 1, name: "plain" });
      cipher.encrypt.mockResolvedValue(encrypted);
      api.update.mockResolvedValue(acknowledgement);

      await expect(
        saveVaultCipher({
          editor: {
            type: 1,
            name: "plain",
            organizationId: "org-1",
            collectionIds,
          } as never,
          selectedItem: {
            id: "cipher-1",
            organizationId: "org-1",
            collectionIds: ["collection-a"],
            revisionDate: "2026-08-13T00:00:00.000Z",
          } as never,
          isCreating: false,
          isEditing: true,
          resolveOwnerKey: () => ({
            encKey: new Uint8Array(32),
            macKey: new Uint8Array(32),
          }),
        }),
      ).resolves.toBe(acknowledgement);
      expect(api.update).toHaveBeenCalledWith("cipher-1", {
        ...encrypted,
        lastKnownRevisionDate: "2026-08-13T00:00:00.000Z",
      });
      expect(api.updateCollections).toHaveBeenCalledTimes(
        expectedCollectionCalls,
      );
      if (expectedCollectionCalls)
        expect(api.updateCollections).toHaveBeenCalledWith(
          "cipher-1",
          collectionIds,
        );
    },
  );

  it("clones an organization cipher and its attachments into the personal vault", async () => {
    cipher.buildPayload.mockReturnValue({ type: 1, name: "Shared" });
    cipher.encrypt.mockResolvedValue({
      type: 1,
      name: "encrypted",
      organizationId: null,
    });
    api.create.mockResolvedValue({ id: "personal-copy", key: "personal-key" });
    attachments.download.mockResolvedValue({
      bytes: new Uint8Array([1, 2, 3]),
      fileName: "secret.txt",
    });
    const personalKeys = {
      encKey: new Uint8Array(32),
      macKey: new Uint8Array(32),
    };

    await cloneVaultCipherToPersonal(
      {
        id: "organization-item",
        organizationId: "org-1",
        attachments: [{ id: "attachment-1" }],
      } as never,
      personalKeys,
    );

    expect(cipher.encrypt).toHaveBeenCalledWith(
      expect.objectContaining({
        key: null,
        organizationId: null,
        collectionIds: [],
      }),
      personalKeys.encKey,
      personalKeys.macKey,
    );
    expect(attachments.download).toHaveBeenCalledWith(
      "organization-item",
      expect.objectContaining({ id: "attachment-1" }),
    );
    expect(attachments.upload).toHaveBeenCalledWith(
      expect.objectContaining({ id: "personal-copy" }),
      expect.objectContaining({ name: "secret.txt" }),
      personalKeys,
    );
  });

  it.each([
    ["delete", api.deleteMany],
    ["restore", api.restoreMany],
    ["permanent", api.permanentMany],
    ["archive", api.archiveMany],
    ["unarchive", api.unarchiveMany],
  ] as const)(
    "uses one batch request for %s across personal and shared items",
    async (action, many) => {
      await applyVaultBulkAction(action, [
        { id: "personal" },
        { id: "organization", organizationId: "org-1" },
      ]);
      expect(many).toHaveBeenCalledExactlyOnceWith(["personal", "organization"]);
    },
  );
});
