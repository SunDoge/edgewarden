import { CipherType } from "@edgewarden/shared";
import { strToU8, zipSync } from "fflate";
import { describe, expect, it, vi } from "vitest";
import { decryptAttachmentFile } from "./attachment-crypto";
import { decryptSealedCipher } from "./cipher-crypto";
import {
  downloadVaultAttachment,
  uploadVaultAttachment,
} from "./vault-attachments";
import { encryptTransferDocument } from "./vault-transfer";
import { exportVaultZip, readVaultZip } from "./vault-transfer-zip";
import type { VaultAttachment, VaultCipher } from "./vault-types";
import { makeV2AccountKey } from "./vault-v2-crypto";

const api = vi.hoisted(() => ({
  createAttachmentApi: vi.fn(),
  uploadAttachmentApi: vi.fn(),
}));

vi.mock("./api-vault", () => api);
vi.mock("./vault-attachments", async (original) => ({
  ...(await original<typeof import("./vault-attachments")>()),
  downloadVaultAttachment: vi.fn(),
}));

function cipher(overrides: Partial<VaultCipher>): VaultCipher {
  return {
    id: "item",
    organizationId: null,
    folderId: null,
    type: CipherType.Login,
    name: "Same",
    notes: null,
    fields: null,
    data: null,
    login: null,
    secureNote: null,
    card: null,
    identity: null,
    sshKey: null,
    favorite: false,
    reprompt: 0,
    key: null,
    attachments: null,
    collectionIds: [],
    revisionDate: "2026-01-01T00:00:00.000Z",
    creationDate: "2026-01-01T00:00:00.000Z",
    deletedDate: null,
    archivedDate: null,
    passwordHistory: null,
    object: "cipher",
    ...overrides,
  };
}

function attachment(id: string): VaultAttachment {
  return {
    id,
    fileName: "a.txt",
    size: 30,
    sizeName: "30 Bytes",
    key: null,
    object: "attachment",
    _keys: { enc: new Uint8Array(32), mac: new Uint8Array(32) },
  };
}

function officialZip(names: string[]) {
  return new Blob([
    zipSync({
      "data.json": strToU8(
        JSON.stringify({
          encrypted: false,
          items: names.map((name) => ({ name, type: 1 })),
        }),
      ),
      "attachments/Router_setup/recovery.txt": strToU8("test attachment"),
    }),
  ]);
}

describe("vault ZIP transfer", () => {
  it("reads the Bitwarden directory layout", async () => {
    const result = await readVaultZip(officialZip(["Other", "Router/setup"]));
    const [file] = result.attachments.get(result.document.items[1]) ?? [];
    expect(file.name).toBe("recovery.txt");
    expect(await file.text()).toBe("test attachment");
  });

  it("uploads and reads an imported ZIP attachment using the V2 item key", async () => {
    const key = makeV2AccountKey();
    const { document, attachments } = await readVaultZip(
      officialZip(["Router/setup"]),
    );
    const payload = await encryptTransferDocument(document, key);
    const [file] = attachments.get(document.items[0])!;
    const imported = cipher({
      id: "imported-item",
      key: payload.ciphers[0].key ?? null,
      data: payload.ciphers[0].data ?? null,
    });
    api.createAttachmentApi.mockResolvedValueOnce({
      attachmentId: "attachment-id",
      url: "/upload",
    });
    await uploadVaultAttachment(imported, file, key);
    const [id, metadata] = api.createAttachmentApi.mock.calls[0];
    expect(id).toBe(imported.id);
    expect(metadata.fileName).not.toContain(file.name);
    const [url, bytes] = api.uploadAttachmentApi.mock.calls[0];
    expect(url).toBe("/upload");

    const opened = await decryptSealedCipher(
      cipher({
        ...imported,
        attachments: [{ ...attachment("attachment-id"), ...metadata }],
      }),
      key,
    );
    const [openedFile] = opened.attachments!;
    expect(openedFile.fileName).toBe("recovery.txt");
    expect(await decryptAttachmentFile(bytes, openedFile._keys)).toEqual(
      strToU8("test attachment"),
    );
  });

  it("rejects a name collision in an official archive without an attachment map", async () => {
    await expect(
      readVaultZip(officialZip(["Router/setup", "Router_setup"])),
    ).rejects.toThrow("Cannot match attachments to a unique vault item");
  });

  it("round-trips duplicate item and file names using the attachment map", async () => {
    vi.mocked(downloadVaultAttachment)
      .mockResolvedValueOnce({ bytes: strToU8("first"), fileName: "a.txt" })
      .mockResolvedValueOnce({ bytes: strToU8("second"), fileName: "a.txt" });
    const ciphers = [
      cipher({ id: "a" }),
      cipher({
        id: "b",
        attachments: [attachment("f1"), attachment("f2")],
      }),
      cipher({ id: "org", name: "Shared", organizationId: "org" }),
    ];
    const result = await readVaultZip(
      new Blob([await exportVaultZip([], ciphers)]),
    );
    expect(result.document.items.map((item) => item.id)).toEqual(["a", "b"]);
    expect(result.attachments.has(result.document.items[0])).toBe(false);
    const files = result.attachments.get(result.document.items[1]) ?? [];
    expect(files.map((file) => file.name)).toEqual(["a.txt", "a_1.txt"]);
    expect(await Promise.all(files.map((file) => file.text()))).toEqual([
      "first",
      "second",
    ]);
  });
});
