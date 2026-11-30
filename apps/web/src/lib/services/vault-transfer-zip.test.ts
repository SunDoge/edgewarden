import { CipherType } from "@edgewarden/shared";
import { strToU8, zipSync } from "fflate";
import { describe, expect, it, vi } from "vitest";
import { downloadVaultAttachment } from "./vault-attachments";
import { exportVaultZip, readVaultZip } from "./vault-transfer-zip";
import type { VaultAttachment, VaultCipher } from "./vault-types";

vi.mock("./vault-attachments", () => ({ downloadVaultAttachment: vi.fn() }));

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
