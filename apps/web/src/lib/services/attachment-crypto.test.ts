import type { CipherResponse } from "@edgewarden/shared";
import { describe, expect, it } from "vitest";
import {
  decryptAttachmentFile,
  decryptAttachmentMetadata,
  prepareAttachment,
  safeAttachmentFileName,
} from "./attachment-crypto";
import { decryptCipher } from "./cipher-crypto";
import { decryptStr, encryptBw, encryptBwFileData } from "./crypto";
import { openVaultAttachment } from "./vault-attachments";

describe("attachment client-side encryption", () => {
  it("encrypts metadata and bytes before upload and round-trips locally", async () => {
    const userEnc = crypto.getRandomValues(new Uint8Array(32));
    const userMac = crypto.getRandomValues(new Uint8Array(32));
    const itemRaw = crypto.getRandomValues(new Uint8Array(64));
    const cipher = { key: await encryptBw(itemRaw, userEnc, userMac) };
    const prepared = await prepareAttachment(
      cipher as any,
      new File(["top secret"], "payroll.txt"),
      userEnc,
      userMac,
    );
    expect(JSON.stringify(prepared.metadata)).not.toMatch(/payroll|top secret/);
    expect(
      await decryptStr(
        prepared.metadata.fileName,
        itemRaw.slice(0, 32),
        itemRaw.slice(32),
      ),
    ).toBe("payroll.txt");
    expect(new TextDecoder().decode(prepared.encryptedData)).not.toContain(
      "top secret",
    );
    const attachment = await decryptAttachmentMetadata(
      {
        id: "a",
        size: prepared.encryptedData.length,
        sizeName: "",
        object: "attachment",
        ...prepared.metadata,
      } as any,
      cipher as any,
      userEnc,
      userMac,
    );
    expect(attachment.fileName).toBe("payroll.txt");
    expect(
      new TextDecoder().decode(
        await decryptAttachmentFile(prepared.encryptedData, attachment._keys),
      ),
    ).toBe("top secret");
  });

  it("rejects tampered encrypted content", async () => {
    const userEnc = crypto.getRandomValues(new Uint8Array(32));
    const userMac = crypto.getRandomValues(new Uint8Array(32));
    const prepared = await prepareAttachment(
      { key: null } as any,
      new File(["secret"], "a.txt"),
      userEnc,
      userMac,
    );
    const attachment = await decryptAttachmentMetadata(
      {
        id: "a",
        size: 1,
        sizeName: "",
        object: "attachment",
        ...prepared.metadata,
      } as any,
      { key: null } as any,
      userEnc,
      userMac,
    );
    prepared.encryptedData[prepared.encryptedData.length - 1] ^= 1;
    await expect(
      decryptAttachmentFile(prepared.encryptedData, attachment._keys),
    ).rejects.toThrow();
  });

  it.each([
    { owner: "account", organizationId: null },
    { owner: "organization", organizationId: "shared-vault" },
  ])(
    "opens an item and authenticates a legacy attachment encrypted with the $owner key",
    async ({ organizationId }) => {
      const ownerEnc = crypto.getRandomValues(new Uint8Array(32));
      const ownerMac = crypto.getRandomValues(new Uint8Array(32));
      const itemKey = organizationId
        ? crypto.getRandomValues(new Uint8Array(64))
        : null;
      const itemEnc = itemKey?.slice(0, 32) ?? ownerEnc;
      const itemMac = itemKey?.slice(32) ?? ownerMac;
      const encoder = new TextEncoder();
      const bytes = encoder.encode("legacy attachments contain original bytes");
      const encrypted = await encryptBwFileData(bytes, ownerEnc, ownerMac);
      const cipher: CipherResponse = {
        id: "test-item",
        organizationId,
        type: 2,
        name: await encryptBw(
          encoder.encode("Note with a legacy attachment"),
          itemEnc,
          itemMac,
        ),
        notes: null,
        folderId: null,
        fields: null,
        data: null,
        login: null,
        secureNote: { type: 0 },
        card: null,
        identity: null,
        sshKey: null,
        favorite: false,
        reprompt: 0,
        key: itemKey ? await encryptBw(itemKey, ownerEnc, ownerMac) : null,
        attachments: [
          {
            id: "legacy-attachment",
            key: null,
            fileName: await encryptBw(
              encoder.encode("legacy.txt"),
              itemEnc,
              itemMac,
            ),
            size: encrypted.byteLength,
            sizeName: "",
            object: "attachment",
          },
        ],
        collectionIds: [],
        revisionDate: "2026-12-01T00:00:00Z",
        creationDate: "2026-12-01T00:00:00Z",
        deletedDate: null,
        archivedDate: null,
        passwordHistory: null,
        object: "cipher",
      };
      const opened = await decryptCipher(cipher, ownerEnc, ownerMac);
      expect(opened.name).toBe("Note with a legacy attachment");
      const attachment = opened.attachments?.[0];
      if (!attachment)
        throw new Error("Expected the legacy attachment to be visible");
      expect(await openVaultAttachment(encrypted, attachment)).toEqual({
        bytes,
        fileName: "legacy.txt",
      });
      encrypted[encrypted.length - 1] ^= 1;
      await expect(openVaultAttachment(encrypted, attachment)).rejects.toThrow(
        "MAC mismatch",
      );
    },
  );

  it("sanitizes download file names", () =>
    expect(safeAttachmentFileName("../secret\0.txt")).toBe(".._secret_.txt"));
});
