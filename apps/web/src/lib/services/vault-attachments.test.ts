import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  create: vi.fn(),
  remove: vi.fn(),
  download: vi.fn(),
  upload: vi.fn(),
  decrypt: vi.fn(),
  prepare: vi.fn(),
  safeName: vi.fn(),
  fetch: vi.fn(),
  openCipher: vi.fn(),
}));

vi.mock("./api-vault", () => ({
  createAttachmentApi: mocks.create,
  deleteAttachmentApi: mocks.remove,
  downloadAttachmentApi: mocks.download,
  fetchCipherApi: mocks.fetch,
  uploadAttachmentApi: mocks.upload,
}));
vi.mock("./vault-hydration", () => ({
  decryptVaultCipher: mocks.openCipher,
}));

vi.mock("./attachment-crypto", () => ({
  decryptAttachmentFile: mocks.decrypt,
  prepareAttachment: mocks.prepare,
  safeAttachmentFileName: mocks.safeName,
}));

import {
  downloadVaultAttachment,
  upgradeLegacyAttachmentsForSharing,
  upgradeLegacyVaultAttachment,
  uploadVaultAttachment,
} from "./vault-attachments";

const cipher = { id: "cipher-1", key: null };
const ownerKeys = {
  encKey: new Uint8Array([1]),
  macKey: new Uint8Array([2]),
};

describe("vault attachment actions", () => {
  beforeEach(() => vi.clearAllMocks());

  it("creates metadata before uploading encrypted bytes", async () => {
    const encryptedData = new Uint8Array([3, 4]);
    const metadata = { fileName: "encrypted", key: "key", fileSize: 2 };
    mocks.prepare.mockResolvedValue({ metadata, encryptedData });
    mocks.create.mockResolvedValue({ attachmentId: "attachment-1", url: "/u" });
    mocks.upload.mockResolvedValue(undefined);

    await uploadVaultAttachment(cipher, {} as File, ownerKeys);

    expect(mocks.create).toHaveBeenCalledWith(cipher.id, metadata);
    expect(mocks.upload).toHaveBeenCalledWith("/u", encryptedData);
    expect(mocks.remove).not.toHaveBeenCalled();
  });

  it("removes orphaned metadata when the data upload fails", async () => {
    mocks.prepare.mockResolvedValue({
      metadata: {},
      encryptedData: new Uint8Array(),
    });
    mocks.create.mockResolvedValue({ attachmentId: "attachment-1", url: "/u" });
    mocks.upload.mockRejectedValue(new Error("upload failed"));
    mocks.remove.mockResolvedValue(undefined);

    await expect(
      uploadVaultAttachment(cipher, {} as File, ownerKeys),
    ).rejects.toThrow("upload failed");
    expect(mocks.remove).toHaveBeenCalledWith(cipher.id, "attachment-1");
  });

  it("downloads, decrypts and sanitizes the attachment name", async () => {
    const encrypted = new Uint8Array([5]);
    const bytes = new Uint8Array([6]);
    const keys = { enc: new Uint8Array([7]), mac: new Uint8Array([8]) };
    mocks.download.mockResolvedValue(encrypted);
    mocks.decrypt.mockResolvedValue(bytes);
    mocks.safeName.mockReturnValue("safe.txt");

    await expect(
      downloadVaultAttachment("cipher-1", {
        id: "attachment-1",
        fileName: "../unsafe.txt",
        _keys: keys,
      }),
    ).resolves.toEqual({ bytes, fileName: "safe.txt" });
    expect(mocks.decrypt).toHaveBeenCalledWith(encrypted, keys);
  });

  describe("upgrading a legacy attachment", () => {
    const item = { ...cipher, revisionDate: "2026-12-07T00:00:00.000Z" };
    const legacy = {
      id: "legacy-attachment",
      fileName: "original.txt",
      _keys: { enc: ownerKeys.encKey, mac: ownerKeys.macKey },
    };
    const replacement = { attachmentId: "replacement", url: "/upload" };
    const metadata = {
      fileName: "encrypted",
      key: "encrypted-key",
      fileSize: 4,
    };
    beforeEach(() => {
      mocks.download.mockResolvedValue(new Uint8Array([1]));
      mocks.decrypt.mockResolvedValue(new Uint8Array());
      mocks.prepare.mockResolvedValue({
        metadata,
        encryptedData: new Uint8Array([4, 5]),
      });
      mocks.create.mockResolvedValue(replacement);
      mocks.upload.mockResolvedValue(undefined);
      mocks.remove.mockResolvedValue(undefined);
    });

    it("preserves an empty legacy file and deletes it only after the replacement is uploaded", async () => {
      await expect(
        upgradeLegacyVaultAttachment(item, legacy, ownerKeys),
      ).resolves.toBe(replacement.attachmentId);
      expect(mocks.download).toHaveBeenCalledWith(item.id, legacy.id);
      const file = mocks.prepare.mock.calls[0][1] as File;
      expect({ name: file.name, size: file.size }).toEqual({
        name: legacy.fileName,
        size: 0,
      });
      expect(mocks.prepare.mock.calls[0][4]).toMatchObject({
        allowEmpty: true,
      });
      expect(mocks.create).toHaveBeenCalledWith(item.id, {
        ...metadata,
        lastKnownRevisionDate: item.revisionDate,
      });
      expect(mocks.remove).toHaveBeenCalledExactlyOnceWith(
        item.id,
        legacy.id,
        replacement.attachmentId,
      );
      expect(mocks.upload.mock.invocationCallOrder[0]).toBeLessThan(
        mocks.remove.mock.invocationCallOrder[0],
      );
    });

    it("keeps the original if uploading the replacement fails", async () => {
      mocks.upload.mockRejectedValue(new Error("upload failed"));
      await expect(
        upgradeLegacyVaultAttachment(item, legacy, ownerKeys),
      ).rejects.toThrow("upload failed");
      expect(mocks.remove).toHaveBeenCalledExactlyOnceWith(
        item.id,
        replacement.attachmentId,
      );
    });

    it("retains the uploaded replacement if deleting the original fails", async () => {
      mocks.remove.mockRejectedValue(new Error("delete failed"));
      await expect(
        upgradeLegacyVaultAttachment(item, legacy, ownerKeys),
      ).resolves.toBeNull();
      expect(mocks.remove).toHaveBeenCalledExactlyOnceWith(
        item.id,
        legacy.id,
        replacement.attachmentId,
      );
    });

    it.each([false, true])(
      "only adopts the new item revision if no other fields changed (concurrent edit=%s)",
      async (concurrentEdit) => {
        const sourceKey = { algorithm: "legacy" as const, ...ownerKeys };
        const original = {
          ...item,
          notes: "encrypted-original",
          attachments: [{ ...legacy, key: null }],
        };
        const upgraded = {
          ...original,
          notes: concurrentEdit ? "encrypted-other-edit" : original.notes,
          revisionDate: "2026-12-07T00:00:02.000Z",
          attachments: [{ id: replacement.attachmentId, key: "encrypted-key" }],
        };
        mocks.fetch
          .mockResolvedValueOnce(original)
          .mockResolvedValueOnce(upgraded);
        mocks.openCipher.mockResolvedValueOnce(upgraded);
        const sharing = upgradeLegacyAttachmentsForSharing(
          original as never,
          sourceKey,
        );
        if (concurrentEdit) {
          await expect(sharing).rejects.toThrow("This item changed");
          expect(mocks.openCipher).not.toHaveBeenCalled();
        } else {
          await expect(sharing).resolves.toEqual(upgraded);
          expect(mocks.openCipher).toHaveBeenCalledWith(upgraded, sourceKey);
        }
        expect(mocks.remove).toHaveBeenCalledWith(
          item.id,
          legacy.id,
          replacement.attachmentId,
        );
      },
    );
  });
});
