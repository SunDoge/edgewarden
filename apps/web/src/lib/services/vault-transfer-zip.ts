import type { FolderResponse } from "@edgewarden/shared";
import { safeAttachmentFileName } from "./attachment-crypto";
import { downloadVaultAttachment } from "./vault-attachments";
import {
  buildBitwardenJson,
  buildPlainExportDocument,
  parseVaultImport,
  type TransferDocument,
} from "./vault-transfer";
import type { VaultCipher } from "./vault-types";

const MAX_ARCHIVE_BYTES = 128 * 1024 * 1024;
const MAX_ENTRIES = 5_000;
const MANIFEST = "edgewarden-attachment-map.json";
const ATTACHMENT_PATH = /^attachments\/([^/]+)\/([^/]+)$/;

function itemDirectory(name: string): string {
  return name.replace(/[/\\><:"|?*]/g, "_").replace(/__+/g, "_");
}

function uniqueName(name: string, used: Set<string>, extension = ""): string {
  let result = name + extension;
  for (let count = 1; used.has(result); count++) {
    result = `${name}_${count}${extension}`;
  }
  used.add(result);
  return result;
}

export async function exportVaultZip(
  folders: FolderResponse[],
  ciphers: VaultCipher[],
): Promise<Uint8Array<ArrayBuffer>> {
  const { strToU8, zip } = await import("fflate");
  const personal = ciphers.filter(
    (item) => !item.organizationId && !item.deletedDate,
  );
  const files: Record<string, Uint8Array> = Object.create(null);
  files["data.json"] = strToU8(
    buildBitwardenJson(buildPlainExportDocument(folders, personal)),
  );
  const mapping: Record<string, number> = Object.create(null);
  const directories = new Set<string>();
  let count = 0;
  let total = files["data.json"].byteLength;
  for (const [index, cipher] of personal.entries()) {
    if (!cipher.attachments?.length) continue;
    const name = itemDirectory(cipher.name);
    const directory = uniqueName(
      name && name !== "." && name !== ".." ? name : "item",
      directories,
    );
    const attachmentNames = new Set<string>();
    for (const attachment of cipher.attachments) {
      if (++count > MAX_ENTRIES - 2) {
        throw new Error("ZIP contains too many attachments");
      }
      if (total + Number(attachment.size) > MAX_ARCHIVE_BYTES) {
        throw new Error("Vault ZIP exceeds the 128 MiB limit");
      }
      const { bytes, fileName } = await downloadVaultAttachment(
        cipher.id,
        attachment,
      );
      total += bytes.byteLength;
      if (total > MAX_ARCHIVE_BYTES)
        throw new Error("Vault ZIP exceeds the 128 MiB limit");
      const safeName =
        fileName === "." || fileName === ".."
          ? "attachment"
          : fileName.replace(/[><:"|?*]/g, "_");
      const dot = safeName.lastIndexOf(".");
      const base = dot > 0 ? safeName.slice(0, dot) : safeName;
      const extension = dot > 0 ? safeName.slice(dot) : "";
      const path = `attachments/${directory}/${uniqueName(base, attachmentNames, extension)}`;
      files[path] = bytes;
      mapping[path] = index;
    }
  }
  files[MANIFEST] = strToU8(JSON.stringify(mapping));
  if (total + files[MANIFEST].byteLength > MAX_ARCHIVE_BYTES) {
    throw new Error("Vault ZIP exceeds the 128 MiB limit");
  }
  return new Promise((resolve, reject) => {
    zip(files, { level: 0 }, (error, data) =>
      error ? reject(error) : resolve(data),
    );
  });
}

export async function readVaultZip(file: Blob): Promise<{
  document: TransferDocument;
  attachments: Map<TransferDocument["items"][number], File[]>;
}> {
  if (file.size > MAX_ARCHIVE_BYTES + 4 * 1024 * 1024) {
    throw new Error("Vault ZIP exceeds the 128 MiB limit");
  }
  const { strFromU8, unzip } = await import("fflate");
  const bytes = new Uint8Array(await file.arrayBuffer());
  const sizes = new Map<string, number>();
  let expandedSize = 0;
  let validationError: Error | undefined;
  const files = await new Promise<Record<string, Uint8Array<ArrayBuffer>>>(
    (resolve, reject) => {
      unzip(
        bytes,
        {
          filter: ({ name, originalSize }) => {
            if (validationError) return false;
            if (sizes.has(name) || sizes.size >= MAX_ENTRIES) {
              validationError = new Error(
                "ZIP contains duplicate or excessive entries",
              );
              return false;
            }
            sizes.set(name, originalSize);
            expandedSize += originalSize;
            if (expandedSize > MAX_ARCHIVE_BYTES)
              validationError = new Error(
                "Vault ZIP exceeds the 128 MiB limit",
              );
            return (
              !validationError &&
              (name === "data.json" ||
                name === MANIFEST ||
                (name.startsWith("attachments/") && !name.endsWith("/")))
            );
          },
        },
        (error, data) =>
          error || validationError
            ? reject(error ?? validationError)
            : resolve(data),
      );
    },
  );
  for (const [name, data] of Object.entries(files)) {
    if (data.byteLength !== sizes.get(name))
      throw new Error("ZIP entry has an invalid size");
  }
  if (!Object.hasOwn(files, "data.json"))
    throw new Error("ZIP has no data.json");
  const document = parseVaultImport(strFromU8(files["data.json"]), "json");
  const manifest: unknown = Object.hasOwn(files, MANIFEST)
    ? JSON.parse(strFromU8(files[MANIFEST]))
    : undefined;
  if (
    manifest !== undefined &&
    (!manifest || typeof manifest !== "object" || Array.isArray(manifest))
  ) {
    throw new Error("Invalid attachment map");
  }
  const candidates = new Map<string, Set<number>>();
  if (!manifest) {
    for (const [index, item] of document.items.entries()) {
      const name = itemDirectory(item.name ?? "");
      // Official exports number repeated names only among items with attachments.
      // A name alone cannot identify which duplicate owned a file.
      const matches = candidates.get(name) ?? new Set<number>();
      matches.add(index);
      candidates.set(name, matches);
    }
  }
  const attachments = new Map<TransferDocument["items"][number], File[]>();
  for (const [path, data] of Object.entries(files)) {
    if (!path.startsWith("attachments/")) continue;
    const match = ATTACHMENT_PATH.exec(path);
    if (
      !match ||
      match[1] === "." ||
      match[1] === ".." ||
      match[2] === "." ||
      match[2] === ".." ||
      path.includes("\\")
    ) {
      throw new Error("Invalid attachment path in ZIP");
    }
    const directory = match[1];
    const matches = new Set(candidates.get(directory));
    const numbered = /^(.*)_[1-9]\d*$/.exec(directory);
    const duplicates = numbered ? candidates.get(numbered[1]) : undefined;
    if (duplicates && duplicates.size > 1) {
      for (const index of duplicates) matches.add(index);
    }
    const index = manifest
      ? Object.hasOwn(manifest, path)
        ? (manifest as Record<string, unknown>)[path]
        : undefined
      : matches.size === 1
        ? [...matches][0]
        : undefined;
    if (
      typeof index !== "number" ||
      !Number.isInteger(index) ||
      !document.items[index]
    ) {
      throw new Error(
        `Cannot match attachments to a unique vault item: ${directory}`,
      );
    }
    const item = document.items[index];
    if (data.byteLength === 0)
      throw new Error("ZIP contains an empty attachment");
    const items = attachments.get(item) ?? [];
    items.push(new File([data], safeAttachmentFileName(match[2])));
    attachments.set(item, items);
  }
  return { document, attachments };
}
