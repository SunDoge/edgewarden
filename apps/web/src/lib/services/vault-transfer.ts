import * as m from "#lib/paraglide/messages.js";
import {
  type CipherImportInput,
  type CipherResponse,
  CipherType,
  type FolderResponse,
  parseJsonWithSchema,
} from "@edgewarden/shared";
import * as v from "valibot";
import {
  decryptPasswordProtectedExport,
  isPasswordProtectedExport,
} from "./bitwarden-encrypted-export";
import { encryptCipher, encryptSealedCipher } from "./cipher-crypto";
import { encryptStr } from "./crypto";
import { cipherContentFingerprint } from "./vault-deduplication";
import { parseBitwardenCsv } from "./vault-transfer-csv";
import type { VaultSymmetricKey } from "./vault-v2-crypto";

export { buildBitwardenCsv } from "./vault-transfer-csv";

export interface TransferLogin extends Record<string, unknown> {
  uri?: string | null;
  uris?: Array<{ uri?: string | null; match?: number | null }>;
  username?: string | null;
  password?: string | null;
  totp?: string | null;
  fido2Credentials?: Array<Record<string, unknown>>;
}

export interface TransferItem extends Record<string, unknown> {
  id?: string;
  folderId?: string | null;
  type?: number;
  name?: string;
  notes?: string | null;
  favorite?: boolean;
  reprompt?: number;
  archivedDate?: string | null;
  fields?: Array<Record<string, unknown>> | null;
  login?: TransferLogin | null;
  sshKey?: Record<string, unknown> | null;
}

export interface TransferDocument {
  folders: Array<{ id?: string; name: string; existingId?: string }>;
  items: TransferItem[];
  warnings: string[];
}

export interface EncryptedImportPayload {
  folders: Array<{ id?: string; name: string }>;
  ciphers: NonNullable<CipherImportInput["ciphers"]>;
  folderRelationships: Array<{ key: number; value: number }>;
}

export interface TransferEncryptionProgress {
  processed: number;
  total: number;
  kind: "folder" | "item";
}

export interface ImportDeduplicationResult {
  document: TransferDocument;
  completeDocument: TransferDocument;
  duplicateItems: number;
  duplicateFolders: number;
}

const TYPE_KEYS: Record<number, string> = {
  [CipherType.Login]: "login",
  [CipherType.SecureNote]: "secureNote",
  [CipherType.Card]: "card",
  [CipherType.Identity]: "identity",
  [CipherType.SshKey]: "sshKey",
  [CipherType.BankAccount]: "bankAccount",
  [CipherType.DriversLicense]: "driversLicense",
  [CipherType.Passport]: "passport",
};

const ImportItemSchema = v.record(v.string(), v.unknown());
const ImportFolderSchema = v.looseObject({
  id: v.optional(v.union([v.string(), v.number()])),
  name: v.optional(v.unknown()),
});
const VaultImportObjectSchema = v.looseObject({
  encrypted: v.optional(v.boolean()),
  folders: v.optional(v.array(ImportFolderSchema)),
  items: v.optional(v.array(ImportItemSchema)),
  ciphers: v.optional(v.array(ImportItemSchema)),
});
const VaultImportSourceSchema = v.union([
  v.array(ImportItemSchema),
  VaultImportObjectSchema,
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseVaultImportSource(text: string) {
  return parseJsonWithSchema(text.trim(), VaultImportSourceSchema);
}

/**
 * Compares decrypted vault contents in memory. No plaintext or fingerprint leaves
 * the browser. Item IDs and timestamps are ignored. Folder identity and
 * user-visible secret data remain part of the comparison.
 */
export function deduplicateTransferDocument(
  incoming: TransferDocument,
  existing: TransferDocument,
): ImportDeduplicationResult {
  const existingFolders = existing.folders.flatMap(({ id, name }) =>
    id == null ? [] : [{ id, name }],
  );
  const existingById = new Map(
    existingFolders.map((folder) => [folder.id, folder]),
  );
  const existingByName = Map.groupBy(existingFolders, ({ name }) => name);
  const incomingByName = Map.groupBy(incoming.folders, ({ name }) => name);
  const folderFingerprints = new Map<string, string>();
  const completeFolders = incoming.folders.map((folder) => {
    const exact = folder.id == null ? undefined : existingById.get(folder.id);
    const matches = existingByName.get(folder.name);
    const existingId =
      exact?.name === folder.name
        ? exact.id
        : matches?.length === 1 && incomingByName.get(folder.name)?.length === 1
          ? matches[0].id
          : undefined;
    if (folder.id != null) {
      folderFingerprints.set(
        folder.id,
        existingId ? `existing:${existingId}` : `import:${folder.id}`,
      );
    }
    return existingId ? { ...folder, existingId } : folder;
  });
  const fingerprints = new Set(
    existing.items.map((item) =>
      cipherContentFingerprint(
        item,
        item.folderId != null && existingById.has(String(item.folderId))
          ? `existing:${item.folderId}`
          : null,
      ),
    ),
  );
  const items: TransferItem[] = [];
  let duplicateItems = 0;

  for (const item of incoming.items) {
    const fingerprint = cipherContentFingerprint(
      item,
      item.folderId == null
        ? null
        : folderFingerprints.get(String(item.folderId)),
    );
    if (fingerprints.has(fingerprint)) {
      duplicateItems++;
      continue;
    }
    fingerprints.add(fingerprint);
    items.push(item);
  }

  const referencedFolderIds = new Set(
    items
      .map((item) => item.folderId)
      .filter((folderId) => folderId != null)
      .map(String),
  );
  const folders = completeFolders.filter(
    ({ id, existingId }) =>
      !existingId || (id != null && referencedFolderIds.has(id)),
  );
  const duplicateFolders = completeFolders.filter(
    ({ existingId }) => existingId,
  ).length;

  return {
    document: { folders, items, warnings: incoming.warnings },
    completeDocument: {
      folders: completeFolders,
      items: incoming.items,
      warnings: incoming.warnings,
    },
    duplicateItems,
    duplicateFolders,
  };
}

export function buildPlainExportDocument(
  folders: FolderResponse[],
  ciphers: CipherResponse[],
): TransferDocument {
  return {
    folders: folders.map((folder) => ({ id: folder.id, name: folder.name })),
    items: ciphers
      .filter((cipher) => !cipher.deletedDate)
      .map((cipher) => {
        if (typeof cipher.name !== "string")
          throw new Error(m.ui_transfer_item_not_decrypted());
        const item: TransferItem = {
          id: cipher.id,
          folderId: cipher.folderId,
          type: cipher.type,
          name: cipher.name,
          notes: cipher.notes,
          favorite: cipher.favorite,
          reprompt: cipher.reprompt,
          archivedDate: cipher.archivedDate ?? null,
          fields: Array.isArray(cipher.fields)
            ? cipher.fields.filter(isRecord)
            : null,
          passwordHistory: cipher.passwordHistory,
        };
        const key = TYPE_KEYS[cipher.type];
        if (key) {
          const source = cipher as unknown as Record<string, unknown>;
          item[key] = source[key] ?? (key === "secureNote" ? {} : null);
        }
        return item;
      }),
    warnings: [],
  };
}

export function parseVaultImport(
  text: string,
  format: "json" | "csv" | "auto" = "auto",
): TransferDocument {
  const trimmed = text.trim();
  const selected =
    format === "auto"
      ? trimmed.startsWith("{") || trimmed.startsWith("[")
        ? "json"
        : "csv"
      : format;
  if (selected === "csv") return parseBitwardenCsv(text);
  const raw = parseVaultImportSource(trimmed);
  const source = Array.isArray(raw) ? { items: raw } : raw;
  if (source.encrypted === true) {
    if (isPasswordProtectedExport(source))
      throw new Error(
        m.ui_enter_the_encrypted_export_password_before_importing(),
      );
    throw new Error(
      m.ui_account_restricted_json_can_only_be_imported_into_the_original_bitwarden_account(),
    );
  }
  const folders = Array.isArray(source.folders)
    ? source.folders.map((folder) => ({
        id: folder.id != null ? String(folder.id) : undefined,
        name: String(folder.name ?? "Folder"),
      }))
    : [];
  const items = Array.isArray(source.items)
    ? source.items
    : Array.isArray(source.ciphers)
      ? source.ciphers
      : [];
  if (!folders.length && !items.length)
    throw new Error(m.ui_the_import_file_contains_no_vault_data());
  return {
    folders,
    items: items.map((item, index: number) => ({
      ...item,
      type: Number(item.type || CipherType.Login),
      name: String(item.name ?? `Imported item ${index + 1}`),
      key: undefined,
    })),
    warnings: [],
  };
}

export function inspectEncryptedVaultImport(
  text: string,
): "password-protected" | "account-restricted" | null {
  const source = parseVaultImportSource(text);
  if (
    !source ||
    typeof source !== "object" ||
    !("encrypted" in source) ||
    source.encrypted !== true
  )
    return null;
  return isPasswordProtectedExport(source)
    ? "password-protected"
    : "account-restricted";
}

export async function parseVaultImportFile(
  text: string,
  format: "json" | "csv",
  password?: string,
): Promise<TransferDocument> {
  if (format === "csv") return parseVaultImport(text, format);
  const source = parseVaultImportSource(text);
  if (
    !source ||
    typeof source !== "object" ||
    !("encrypted" in source) ||
    source.encrypted !== true
  ) {
    return parseVaultImport(text, format);
  }
  if (!isPasswordProtectedExport(source)) {
    throw new Error(
      m.ui_account_restricted_json_cannot_be_imported_across_servers_export_password_protec(),
    );
  }
  return parseVaultImport(
    await decryptPasswordProtectedExport(source, password ?? ""),
    "json",
  );
}

export function buildBitwardenJson(document: TransferDocument): string {
  return JSON.stringify(
    { encrypted: false, folders: document.folders, items: document.items },
    null,
    2,
  );
}

export async function encryptTransferDocument(
  document: TransferDocument,
  ownerKey: VaultSymmetricKey,
  onProgress?: (progress: TransferEncryptionProgress) => void,
  folderKey: VaultSymmetricKey = ownerKey,
): Promise<EncryptedImportPayload> {
  const encryptFolder =
    folderKey.algorithm === "legacy"
      ? (name: string) => encryptStr(name, folderKey.encKey, folderKey.macKey)
      : async (name: string) =>
          (await import("./vault-v2-crypto")).encryptV2VaultText(name, folderKey);
  const total = document.folders.length + document.items.length;
  let processed = 0;
  const folderIndexMap = new Map<string, number>();
  const folderIndexByDestination = new Map<string, number>();
  const folders: Array<{ id?: string; name: string }> = [];
  for (const folder of document.folders) {
    const existingIndex = folder.existingId
      ? folderIndexByDestination.get(folder.existingId)
      : undefined;
    if (existingIndex !== undefined) {
      if (folder.id != null)
        folderIndexMap.set(String(folder.id), existingIndex);
      onProgress?.({ processed: ++processed, total, kind: "folder" });
      continue;
    }
    const outputIndex = folders.length;
    if (folder.existingId)
      folderIndexByDestination.set(folder.existingId, outputIndex);
    if (folder.id != null) folderIndexMap.set(String(folder.id), outputIndex);
    folders.push({
      ...(folder.existingId ? { id: folder.existingId } : {}),
      name: await encryptFolder(folder.name || "Folder"),
    });
    onProgress?.({ processed: ++processed, total, kind: "folder" });
  }

  const ciphers: NonNullable<CipherImportInput["ciphers"]> = [];
  const folderRelationships: Array<{ key: number; value: number }> = [];
  for (const [index, item] of document.items.entries()) {
    const {
      id: _id,
      folderId,
      key: _key,
      deletedDate: _deletedDate,
      archivedDate,
      ...payload
    } = item;
    const normalized = {
      ...payload,
      type: Number(payload.type) || CipherType.Login,
      name: String(payload.name || "Imported item"),
      notes: payload.notes == null ? null : String(payload.notes),
      favorite: Boolean(payload.favorite),
      reprompt: Number(payload.reprompt) === 1 ? 1 : 0,
      folderId: null,
      fields: Array.isArray(payload.fields)
        ? payload.fields.filter(isRecord)
        : undefined,
    };
    const cipher =
      ownerKey.algorithm === "legacy"
        ? await encryptCipher(normalized, ownerKey.encKey, ownerKey.macKey)
        : await encryptSealedCipher(normalized, ownerKey);
    const archivedAt =
      typeof archivedDate === "string" ? Date.parse(archivedDate) : NaN;
    ciphers.push({
      ...cipher,
      ...(Number.isFinite(archivedAt)
        ? { archivedDate: new Date(archivedAt).toISOString() }
        : {}),
    });
    onProgress?.({ processed: ++processed, total, kind: "item" });
    if (folderId != null) {
      const folderIndex = folderIndexMap.get(String(folderId));
      if (folderIndex !== undefined)
        folderRelationships.push({ key: index, value: folderIndex });
    }
  }
  return { folders, ciphers, folderRelationships };
}
