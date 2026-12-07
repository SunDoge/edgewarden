import { createHash } from "node:crypto";
import {
  CipherImportSchema,
  type CipherResponse,
  CipherType,
} from "@edgewarden/shared";
import { argon2id } from "hash-wasm";
import { parse } from "valibot";
import { describe, expect, it } from "vitest";
import { decryptCipher, decryptSealedCipher } from "./cipher-crypto";
import {
  decryptPasswordProtectedExport,
  encryptPasswordProtectedExport,
} from "./bitwarden-encrypted-export";
import { decryptStr, encryptBw, hkdfExpand, pbkdf2 } from "./crypto";
import {
  buildBitwardenCsv,
  buildBitwardenJson,
  buildPlainExportDocument,
  deduplicateTransferDocument,
  encryptTransferDocument,
  parseVaultImport,
  parseVaultImportFile,
} from "./vault-transfer";
import { decryptV2VaultText, makeV2AccountKey } from "./vault-v2-crypto";

describe("vault import and export", () => {
  it("creates a portable Bitwarden password-protected export", async () => {
    const plaintext = JSON.stringify({
      encrypted: false,
      folders: [],
      items: [],
    });
    const encrypted = await encryptPasswordProtectedExport(
      plaintext,
      "correct horse battery staple",
    );
    const envelope = JSON.parse(encrypted) as Record<string, unknown>;

    expect(envelope.encrypted).toBe(true);
    expect(envelope.passwordProtected).toBe(true);
    expect(envelope.kdfType).toBe(0);
    expect(envelope.kdfIterations).toBe(600_000);
    expect(envelope.data).toMatch(/^2\./);
    expect(
      await decryptPasswordProtectedExport(
        envelope,
        "correct horse battery staple",
      ),
    ).toBe(plaintext);
    await expect(
      decryptPasswordProtectedExport(envelope, "wrong password"),
    ).rejects.toThrow("Incorrect export password");
  });

  it("detects duplicate decrypted items despite different IDs and timestamps", () => {
    const existing = {
      folders: [{ id: "existing-folder", name: "Work" }],
      warnings: [],
      items: [
        {
          id: "existing-item",
          folderId: "existing-folder",
          revisionDate: "2026-08-12T00:00:00Z",
          type: CipherType.Login,
          name: "Example",
          login: { username: "alice", password: "secret" },
        },
      ],
    };
    const incoming = {
      folders: [{ id: "import-folder", name: "Work" }],
      warnings: [],
      items: [
        {
          id: "import-item",
          folderId: "import-folder",
          creationDate: "2020-01-01T00:00:00Z",
          type: CipherType.Login,
          name: "Example",
          login: { password: "secret", username: "alice" },
        },
      ],
    };

    const result = deduplicateTransferDocument(incoming, existing);
    expect(result.duplicateItems).toBe(1);
    expect(result.duplicateFolders).toBe(1);
    expect(result.document.items).toEqual([]);
    expect(result.document.folders).toEqual([]);
  });

  it("keeps changed secrets and folders needed by retained items", () => {
    const existing = {
      folders: [{ id: "old-folder", name: "Work" }],
      warnings: [],
      items: [
        {
          folderId: "old-folder",
          type: CipherType.Login,
          name: "Example",
          login: { username: "alice", password: "old" },
        },
      ],
    };
    const incoming = {
      folders: [{ id: "new-folder", name: "Work" }],
      warnings: [],
      items: [
        {
          folderId: "new-folder",
          type: CipherType.Login,
          name: "Example",
          login: { username: "alice", password: "new" },
        },
      ],
    };

    const result = deduplicateTransferDocument(incoming, existing);
    expect(result.duplicateItems).toBe(0);
    expect(result.document.items).toHaveLength(1);
    expect(result.document.folders).toEqual([
      { ...incoming.folders[0], existingId: "old-folder" },
    ]);
  });

  it("keeps different accounts on the same website during import", () => {
    const existing = {
      folders: [],
      warnings: [],
      items: [
        {
          type: CipherType.Login,
          name: "GitHub",
          login: {
            username: "alice",
            password: "shared-password",
            uris: [{ uri: "https://github.com" }],
          },
        },
      ],
    };
    const incoming = {
      folders: [],
      warnings: [],
      items: [
        {
          type: CipherType.Login,
          name: "GitHub",
          login: {
            username: "bob",
            password: "shared-password",
            uris: [{ uri: "https://github.com/login" }],
          },
        },
      ],
    };

    const result = deduplicateTransferDocument(incoming, existing);
    expect(result.duplicateItems).toBe(0);
    expect(result.document.items).toEqual(incoming.items);
  });

  it("deduplicates repeated items inside a single import", () => {
    const item = {
      type: CipherType.SecureNote,
      name: "Recovery",
      notes: "codes",
      secureNote: { type: 0 },
    };
    const result = deduplicateTransferDocument(
      { folders: [], warnings: [], items: [item, { ...item }] },
      { folders: [], warnings: [], items: [] },
    );
    expect(result.duplicateItems).toBe(1);
    expect(result.document.items).toEqual([item]);
  });

  it("treats Bitwarden empty defaults as the same item after a sync round trip", () => {
    const result = deduplicateTransferDocument(
      {
        folders: [],
        warnings: [],
        items: [
          {
            type: CipherType.Login,
            name: "Example",
            notes: "",
            fields: [],
            passwordHistory: [],
            login: {
              username: "alice",
              password: "secret",
              totp: null,
              uris: [{ uri: "https://example.com", match: null }],
              fido2Credentials: [],
            },
          },
        ],
      },
      {
        folders: [],
        warnings: [],
        items: [
          {
            type: CipherType.Login,
            name: "Example",
            notes: null,
            fields: null,
            passwordHistory: null,
            login: {
              username: "alice",
              password: "secret",
              uris: [{ uri: "https://example.com" }],
            },
          },
        ],
      },
    );

    expect(result.duplicateItems).toBe(1);
    expect(result.document.items).toEqual([]);
  });

  it("ignores server metadata but keeps user-visible secret differences", () => {
    const existingItem = {
      type: CipherType.Login,
      name: "Example",
      login: {
        username: "alice",
        password: "secret",
        uris: [
          {
            uri: "https://example.com",
            match: null,
            uriChecksum: "server-generated",
          },
        ],
        passwordRevisionDate: "2026-08-13T00:00:00Z",
        futureServerDefault: true,
      },
    };
    const sameImport = {
      type: CipherType.Login,
      name: "Example",
      login: {
        username: "alice",
        password: "secret",
        uris: [{ uri: "https://example.com" }],
      },
    };
    const changedImport = {
      ...sameImport,
      login: { ...sameImport.login, password: "changed" },
    };

    const same = deduplicateTransferDocument(
      { folders: [], warnings: [], items: [sameImport] },
      { folders: [], warnings: [], items: [existingItem] },
    );
    const changed = deduplicateTransferDocument(
      { folders: [], warnings: [], items: [changedImport] },
      { folders: [], warnings: [], items: [existingItem] },
    );

    expect(same.duplicateItems).toBe(1);
    expect(changed.duplicateItems).toBe(0);
  });

  it("exports all type data without wrapped encryption keys or trashed items", () => {
    const items = [
      {
        id: "ssh",
        folderId: null,
        type: CipherType.SshKey,
        name: "SSH",
        notes: null,
        favorite: false,
        reprompt: 0,
        key: "2.sensitive-wrapped-key",
        sshKey: { privateKey: "plain-private" },
        fields: [{ name: "token", value: "plain" }],
        passwordHistory: null,
        deletedDate: null,
      },
      {
        id: "trash",
        folderId: null,
        type: CipherType.Login,
        name: "Trash",
        deletedDate: "2026-01-01",
      },
    ] as any;
    const document = buildPlainExportDocument([], items);
    expect(document.items).toHaveLength(1);
    expect(document.items[0].sshKey?.privateKey).toBe("plain-private");
    expect(JSON.stringify(document)).not.toContain("sensitive-wrapped-key");
    expect(document.items[0]).not.toHaveProperty("key");
  });

  it("round-trips a V2 item, its folder, and archive status through portable JSON", async () => {
    const key = makeV2AccountKey();
    const source = {
      id: "sample-item",
      folderId: "sample-folder",
      type: CipherType.Login,
      name: "Private item",
      notes: "Private notes",
      favorite: true,
      reprompt: 1,
      archivedDate: "2026-07-08T09:10:11.000Z",
      login: { username: "alice", password: "sample-password" },
      fields: [{ type: 0, name: "sample key", value: "sample value" }],
    };
    const payload = parse(
      CipherImportSchema,
      await encryptTransferDocument(
        {
          folders: [{ id: "sample-folder", name: "Private folder" }],
          items: [source],
          warnings: [],
        },
        key,
      ),
    );
    expect(payload.folderRelationships).toEqual([{ key: 0, value: 0 }]);
    expect(payload.folders[0].name).toMatch(/^7\./);
    expect(payload.ciphers[0].key).toMatch(/^7\./);
    expect(payload.ciphers[0].archivedDate).toBe(source.archivedDate);
    expect(JSON.stringify(payload)).not.toMatch(
      /Private|alice|sample-password|sample value/,
    );
    const raw = {
      ...payload.ciphers[0],
      id: source.id,
      folderId: source.folderId,
      name: null,
    } as CipherResponse;
    expect(() => buildPlainExportDocument([], [raw])).toThrow();
    const opened = await decryptSealedCipher(raw, key);
    const folderName = await decryptV2VaultText(payload.folders[0].name, key);
    const document = buildPlainExportDocument(
      [
        {
          object: "folder",
          id: source.folderId,
          name: folderName,
          revisionDate: source.archivedDate,
        },
      ],
      [opened],
    );
    const imported = parseVaultImport(buildBitwardenJson(document));
    expect(imported.folders).toEqual([
      { id: source.folderId, name: "Private folder" },
    ]);
    expect(imported.items[0]).toMatchObject(source);
    expect(document.items[0]).not.toHaveProperty("key");
    expect(document.items[0]).not.toHaveProperty("data");
  });

  it("parses quoted browser CSV fields and folder relationships", () => {
    const parsed = parseVaultImport(
      'name,url,username,password,folder,extra\r\n"Example, Inc",https://example.com,me,"p""ass",Work,"line 1\nline 2"',
      "csv",
    );
    expect(parsed.items[0].name).toBe("Example, Inc");
    expect(parsed.items[0].login?.password).toBe('p"ass');
    expect(parsed.items[0].notes).toBe("line 1\nline 2");
    expect(parsed.folders[0].name).toBe("Work");
  });

  it("rejects malformed CSV instead of importing a truncated secret", () => {
    expect(() =>
      parseVaultImport(
        'name,username,password\r\nExample,me,"unterminated',
        "csv",
      ),
    ).toThrow(/Invalid CSV/);
  });

  it("round-trips login values through Bitwarden-compatible CSV", () => {
    const source = {
      folders: [{ id: "f", name: "Work" }],
      warnings: [],
      items: [
        {
          folderId: "f",
          type: CipherType.Login,
          name: "Site",
          notes: "note",
          favorite: true,
          login: {
            username: "me",
            password: "secret",
            uri: "https://example.com",
            totp: "ABC",
          },
        },
      ],
    };
    const parsed = parseVaultImport(buildBitwardenCsv(source), "csv");
    expect(parsed.items[0].login).toMatchObject({
      username: "me",
      password: "secret",
      uri: "https://example.com",
    });
  });

  it("parses Bitwarden CSV secure notes without turning them into logins", () => {
    const parsed = parseVaultImport(
      "folder,favorite,type,name,notes\r\n,0,note,Recovery,offline codes",
      "csv",
    );
    expect(parsed.items[0]).toMatchObject({
      type: CipherType.SecureNote,
      secureNote: { type: 0 },
      notes: "offline codes",
    });
    expect(parsed.items[0]).not.toHaveProperty("login");
  });

  it("exports non-login types as Bitwarden-compatible notes", () => {
    const csv = buildBitwardenCsv({
      folders: [],
      warnings: [],
      items: [
        { type: CipherType.Card, name: "Visa", card: { number: "4111" } },
      ],
    });
    expect(csv).toContain(",note,Visa,");
    expect(csv).not.toContain(`,${CipherType.Card},`);
    expect(parseVaultImport(csv, "csv").items[0].type).toBe(
      CipherType.SecureNote,
    );
  });

  it("emits canonical unencrypted Bitwarden JSON and rejects encrypted exports", () => {
    const json = buildBitwardenJson({
      folders: [],
      items: [{ type: 1, name: "Site" }],
      warnings: ["internal warning"],
    });
    expect(JSON.parse(json)).toEqual({
      encrypted: false,
      folders: [],
      items: [{ type: 1, name: "Site" }],
    });
    expect(() => parseVaultImport('{"encrypted":true,"items":[]}')).toThrow(
      /Account-restricted JSON/,
    );
  });

  it("decrypts password-protected Bitwarden JSON and preserves stored passkeys", async () => {
    const password = "correct horse battery staple";
    const salt = "base64-export-salt";
    const iterations = 100_000;
    const material = await pbkdf2(password, salt, iterations, 32);
    const encKey = await hkdfExpand(material, "enc", 32);
    const macKey = await hkdfExpand(material, "mac", 32);
    const clearText = JSON.stringify({
      encrypted: false,
      folders: [{ id: "folder", name: "Passkeys" }],
      items: [
        {
          id: "item",
          folderId: "folder",
          type: CipherType.Login,
          name: "Example",
          login: {
            username: "alice",
            fido2Credentials: [
              {
                credentialId: "credential-id",
                keyValue: "private-key",
                rpId: "example.com",
              },
            ],
          },
        },
      ],
    });
    const document = JSON.stringify({
      encrypted: true,
      passwordProtected: true,
      salt,
      kdfType: 0,
      kdfIterations: iterations,
      encKeyValidation_DO_NOT_EDIT: await encryptBw(
        new TextEncoder().encode("validation"),
        encKey,
        macKey,
      ),
      data: await encryptBw(
        new TextEncoder().encode(clearText),
        encKey,
        macKey,
      ),
    });

    const imported = await parseVaultImportFile(document, "json", password);
    expect(imported.folders).toEqual([{ id: "folder", name: "Passkeys" }]);
    expect(imported.items[0].login?.fido2Credentials?.[0]).toMatchObject({
      credentialId: "credential-id",
      keyValue: "private-key",
      rpId: "example.com",
    });
    await expect(
      parseVaultImportFile(document, "json", "wrong password"),
    ).rejects.toThrow(/Incorrect export password|damaged/);
  });

  it("decrypts Bitwarden password-protected exports using Argon2id parameters", async () => {
    const password = "argon export password";
    const salt = "argon-export-salt";
    const material = await argon2id({
      password,
      salt,
      iterations: 2,
      parallelism: 1,
      memorySize: 8 * 1024,
      hashLength: 32,
      outputType: "binary",
    });
    const encKey = await hkdfExpand(material, "enc", 32);
    const macKey = await hkdfExpand(material, "mac", 32);
    const clearText = JSON.stringify({
      encrypted: false,
      folders: [],
      items: [{ type: 1, name: "Argon item" }],
    });
    const document = JSON.stringify({
      encrypted: true,
      passwordProtected: true,
      salt,
      kdfType: 1,
      kdfIterations: 2,
      kdfMemory: 8,
      kdfParallelism: 1,
      encKeyValidation_DO_NOT_EDIT: await encryptBw(
        new TextEncoder().encode("validation"),
        encKey,
        macKey,
      ),
      data: await encryptBw(
        new TextEncoder().encode(clearText),
        encKey,
        macKey,
      ),
    });
    expect(
      (await parseVaultImportFile(document, "json", password)).items[0].name,
    ).toBe("Argon item");
  });

  it("encrypts every sensitive import value before building the API payload", async () => {
    const encKey = crypto.getRandomValues(new Uint8Array(32));
    const macKey = crypto.getRandomValues(new Uint8Array(32));
    const progress: Array<{ processed: number; total: number; kind: string }> =
      [];
    const payload = await encryptTransferDocument(
      {
        folders: [{ id: "folder-1", name: "Secret folder" }],
        warnings: [],
        items: [
          {
            folderId: "folder-1",
            type: CipherType.Login,
            name: "Bank",
            notes: "private",
            favorite: false,
            reprompt: 0,
            login: {
              username: "alice",
              password: "hunter2",
              uris: [{ uri: "https://bank.test", match: null }],
              fido2Credentials: [
                {
                  credentialId: "credential-id",
                  keyType: "public-key",
                  keyAlgorithm: "ECDSA",
                  keyCurve: "P-256",
                  keyValue: "private-passkey-material",
                  rpId: "bank.test",
                  rpName: "Bank",
                  userHandle: "user-handle",
                  userName: "alice",
                  counter: "0",
                  discoverable: "true",
                  creationDate: "2026-08-11T00:00:00.000Z",
                },
              ],
            },
          },
        ],
      },
      { algorithm: "legacy", encKey, macKey },
      (update) => progress.push(update),
    );
    const serialized = JSON.stringify(payload);
    for (const secret of [
      "Secret folder",
      "Bank",
      "private",
      "alice",
      "hunter2",
      "bank.test",
      "credential-id",
      "private-passkey-material",
      "user-handle",
    ])
      expect(serialized).not.toContain(secret);
    expect(await decryptStr(payload.folders[0].name, encKey, macKey)).toBe(
      "Secret folder",
    );
    const decrypted = await decryptCipher(
      payload.ciphers[0] as any,
      encKey,
      macKey,
    );
    expect(decrypted).toMatchObject({
      name: "Bank",
      notes: "private",
      login: {
        username: "alice",
        password: "hunter2",
        uris: [
          {
            uri: "https://bank.test",
            match: null,
            uriChecksum: createHash("sha256")
              .update("https://bank.test")
              .digest("base64"),
          },
        ],
        fido2Credentials: [
          {
            credentialId: "credential-id",
            keyValue: "private-passkey-material",
            rpId: "bank.test",
            userHandle: "user-handle",
          },
        ],
      },
    });
    expect(payload.folderRelationships).toEqual([{ key: 0, value: 0 }]);
    expect(progress).toEqual([
      { processed: 1, total: 2, kind: "folder" },
      { processed: 2, total: 2, kind: "item" },
    ]);
  });

  it("preserves distinct same-named folders in a Bitwarden JSON import", async () => {
    const incoming = parseVaultImport(
      JSON.stringify({
        folders: [
          { id: "source-a", name: "Work" },
          { id: "source-b", name: "Work" },
        ],
        items: ["source-a", "source-b"].map((folderId) => ({
          folderId,
          type: CipherType.Login,
          name: "Same name and credentials",
          login: { username: "alice", password: "secret" },
        })),
      }),
      "json",
    );
    const result = deduplicateTransferDocument(incoming, {
      folders: [{ id: "existing-work", name: "Work" }],
      items: [{ ...incoming.items[0], folderId: "existing-work" }],
      warnings: [],
    });
    expect(result.duplicateItems).toBe(0);
    expect(result.duplicateFolders).toBe(0);
    const encKey = crypto.getRandomValues(new Uint8Array(32));
    const macKey = crypto.getRandomValues(new Uint8Array(32));
    for (const document of [result.document, result.completeDocument]) {
      const payload = await encryptTransferDocument(document, {
        algorithm: "legacy",
        encKey,
        macKey,
      });
      expect(payload.folders).toHaveLength(2);
      expect(payload.folders.map(({ id }) => id)).toEqual([
        undefined,
        undefined,
      ]);
      expect(payload.folderRelationships).toEqual([
        { key: 0, value: 0 },
        { key: 1, value: 1 },
      ]);
      expect(payload.ciphers).toHaveLength(2);
    }
  });

  it("coalesces folder rows that explicitly reuse the same destination ID", async () => {
    const encKey = crypto.getRandomValues(new Uint8Array(32));
    const macKey = crypto.getRandomValues(new Uint8Array(32));
    const payload = await encryptTransferDocument(
      {
        folders: [
          { id: "source-a", name: "Work", existingId: "existing-work" },
          { id: "source-b", name: "Work", existingId: "existing-work" },
        ],
        warnings: [],
        items: [
          { folderId: "source-a", type: CipherType.Login, name: "One" },
          { folderId: "source-b", type: CipherType.Login, name: "Two" },
        ],
      },
      { algorithm: "legacy", encKey, macKey },
    );

    expect(payload.folders).toHaveLength(1);
    expect(payload.folders[0].id).toBe("existing-work");
    expect(payload.folderRelationships).toEqual([
      { key: 0, value: 0 },
      { key: 1, value: 0 },
    ]);
  });
});
