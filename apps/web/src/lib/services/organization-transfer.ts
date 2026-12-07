import * as m from "#lib/paraglide/messages.js";
import type { CipherResponse } from "@edgewarden/shared";
import {
  decryptPasswordProtectedExport,
  encryptPasswordProtectedExport,
} from "./bitwarden-encrypted-export";
import { decryptCipher } from "./cipher-crypto";
import { decryptStr, encryptStr } from "./crypto";
import { rpc, rpcJson, rpcVoid } from "./rpc";
import {
  buildPlainExportDocument,
  encryptTransferDocument,
  inspectEncryptedVaultImport,
  parseVaultImport,
} from "./vault-transfer";
import type { VaultSymmetricKey } from "./vault-v2-crypto";

type Keys = { encKey: Uint8Array; macKey: Uint8Array };
type TransferCollection = {
  id: string;
  name: string;
  externalId?: string | null;
};

export async function importOrganizationJson(
  organizationId: string,
  text: string,
  password: string,
  organizationKeys: Keys,
  personalKey: VaultSymmetricKey,
) {
  const format = inspectEncryptedVaultImport(text);
  if (format === "account-restricted") {
    throw new Error(
      m.ui_account_restricted_json_cannot_be_imported_across_servers_use_a_password_protect(),
    );
  }
  if (format === "password-protected") {
    text = await decryptPasswordProtectedExport(JSON.parse(text), password);
  }
  const payload = JSON.parse(text) as {
    collections?: TransferCollection[];
    items?: unknown[];
    ciphers?: unknown[];
    folders?: unknown[];
  };
  const collections = payload.collections ?? [];
  if (
    !Array.isArray(collections) ||
    collections.some(
      (collection) =>
        typeof collection?.id !== "string" ||
        !collection.id ||
        typeof collection.name !== "string" ||
        !collection.name.trim(),
    ) ||
    new Set(collections.map(({ id }) => id)).size !== collections.length
  ) {
    throw new Error(m.ui_invalid_organization_collections());
  }
  const hasItemsOrFolders =
    (payload.items?.length ?? payload.ciphers?.length ?? 0) > 0 ||
    (payload.folders?.length ?? 0) > 0;
  const data =
    collections.length && !hasItemsOrFolders
      ? { folders: [], items: [], warnings: [] }
      : parseVaultImport(text, "json");
  const indexByCollectionId = new Map(
    collections.map(({ id }, index) => [id, index]),
  );
  const collectionRelationships = data.items.flatMap((item, key) => {
    if (item.collectionIds == null) return [];
    if (!Array.isArray(item.collectionIds))
      throw new Error(m.ui_invalid_organization_collections());
    return item.collectionIds.map((id: unknown) => {
      const value =
        typeof id === "string" ? indexByCollectionId.get(id) : undefined;
      if (value === undefined)
        throw new Error(m.ui_invalid_organization_collections());
      return { key, value };
    });
  });
  const encrypted = await encryptTransferDocument(
    {
      ...data,
      items: data.items.map((item) => ({
        ...item,
        organizationId,
        collectionIds: [],
      })),
    },
    { algorithm: "legacy", ...organizationKeys },
    undefined,
    personalKey,
  );
  const encryptedCollections = await Promise.all(
    collections.map(async ({ name, externalId }) => ({
      // Source collection IDs serve only to map relationships in this file.
      name: await encryptStr(
        name,
        organizationKeys.encKey,
        organizationKeys.macKey,
      ),
      externalId: typeof externalId === "string" ? externalId : null,
    })),
  );
  rpcVoid(
    await rpc.api.ciphers["import-organization"].$post({
      query: { organizationId },
      json: {
        ...encrypted,
        collections: encryptedCollections,
        collectionRelationships,
      },
    }),
  );
  return { items: data.items.length, collections: collections.length };
}

export async function exportOrganizationJson(
  organizationId: string,
  password: string,
  { encKey, macKey }: Keys,
) {
  const payload = (await rpcJson(
    await rpc.api.organizations[":orgId"].export.$get({
      param: { orgId: organizationId },
    }),
  )) as { collections: TransferCollection[]; ciphers: CipherResponse[] };
  const collections = await Promise.all(
    payload.collections.map(async ({ id, name, externalId }) => ({
      id,
      organizationId,
      name: await decryptStr(name, encKey, macKey),
      externalId,
    })),
  );
  const ciphers = await Promise.all(
    payload.ciphers.map((cipher) => decryptCipher(cipher, encKey, macKey)),
  );
  const byId = new Map(ciphers.map((cipher) => [cipher.id, cipher]));
  const { items } = buildPlainExportDocument([], ciphers);
  return encryptPasswordProtectedExport(
    JSON.stringify({
      encrypted: false,
      collections,
      items: items.map((item) => ({
        ...item,
        organizationId,
        collectionIds: byId.get(item.id ?? "")?.collectionIds ?? [],
      })),
    }),
    password,
  );
}
