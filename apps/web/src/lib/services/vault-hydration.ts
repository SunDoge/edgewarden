import * as m from "#lib/paraglide/messages.js";
import type {
  CipherResponse,
  CollectionResponse,
  FolderResponse,
  ProfileOrganizationResponse,
  SyncResponse,
} from "@edgewarden/shared";
import { openAccountPrivateKey } from "./account-key-rsa";
import { decryptCipher, decryptSealedCipher } from "./cipher-crypto";
import { decryptStr } from "./crypto";
import { unwrapOrganizationKey } from "./organization-crypto";
import {
  decryptOwnedSend,
  decryptOwnedSendWithSecret,
  type DecryptedSend,
} from "./send-crypto";
import type { VaultSnapshot } from "./vault-db";
import type { VaultCipher } from "./vault-types";
import type { EncryptedOwnedSend } from "./send-types";
import type { VaultSymmetricKey } from "./vault-v2-crypto";

export interface VaultKeyPair {
  encKey: Uint8Array;
  macKey: Uint8Array;
}

export interface HydratedVaultSnapshot {
  ciphers: VaultCipher[];
  folders: FolderResponse[];
  collections: CollectionResponse[];
  organizations: ProfileOrganizationResponse[];
  sends: DecryptedSend[];
  profile: SyncResponse["profile"];
  syncedAt: number;
  organizationKeys: Map<string, VaultKeyPair>;
  warning: string | null;
}

type Settled<T> = { ok: true; value: T } | { ok: false; error: unknown };

async function mapConcurrent<T, R>(
  values: readonly T[],
  mapper: (value: T) => Promise<R>,
  concurrency = 12,
): Promise<Settled<R>[]> {
  const results = new Array<Settled<R>>(values.length);
  let next = 0;
  const worker = async () => {
    while (next < values.length) {
      const index = next++;
      try {
        results[index] = { ok: true, value: await mapper(values[index]) };
      } catch (error) {
        results[index] = { ok: false, error };
      }
    }
  };
  await Promise.all(
    Array.from({ length: Math.min(concurrency, values.length) }, worker),
  );
  return results;
}

export function applyOrganizationAccess(
  ciphers: Array<CipherResponse | VaultCipher>,
  collections: Array<{
    id: string;
    organizationId?: string;
    readOnly?: boolean;
    hidePasswords?: boolean;
  }>,
): VaultCipher[] {
  const visible = new Map(
    collections.map((collection) => [String(collection.id), collection]),
  );
  return ciphers.map((cipher) => {
    if (!cipher.organizationId) return cipher as VaultCipher;
    const ids = cipher.collectionIds ?? [];
    const access = ids
      .map((id) => visible.get(id))
      .filter((collection) => collection !== undefined);
    const readOnly =
      ("readOnly" in cipher && Boolean(cipher.readOnly)) ||
      (typeof cipher.edit === "boolean"
        ? !cipher.edit
        : !ids.length ||
          access.length !== ids.length ||
          access.some((collection) => Boolean(collection.readOnly)));
    const hidePasswords =
      typeof cipher.viewPassword === "boolean"
        ? !cipher.viewPassword
        : access.length > 0 &&
          access.every((collection) => Boolean(collection.hidePasswords));
    return { ...cipher, readOnly, hidePasswords } as VaultCipher;
  });
}

async function unwrapOrganizationKeys(
  profile: SyncResponse["profile"],
  userKey: VaultSymmetricKey,
  warnings: string[],
): Promise<Map<string, VaultKeyPair>> {
  const keys = new Map<string, VaultKeyPair>();
  const organizations = profile.organizations ?? [];
  if (!organizations.length) return keys;
  if (!profile.privateKey) throw new Error("Account private key unavailable");
  const privateKey = await openAccountPrivateKey(profile.privateKey, userKey);
  let failures = 0;
  for (const organization of organizations) {
    try {
      if (!organization.id || !organization.key)
        throw new Error("Missing member key");
      keys.set(
        organization.id,
        await unwrapOrganizationKey(organization.key, privateKey),
      );
    } catch (error) {
      console.error(
        "Failed to unwrap organization key",
        organization.id,
        error,
      );
      failures++;
    }
  }
  if (failures)
    warnings.push(
      m.ui_unable_to_decrypt_value_organization_keys_related_items_have_been_quarantined(
        { value0: failures },
      ),
    );
  return keys;
}

export async function decryptVaultCipher(
  cipher: CipherResponse,
  key: VaultSymmetricKey,
): Promise<VaultCipher> {
  if (key.algorithm === "legacy")
    return decryptCipher(cipher, key.encKey, key.macKey);
  if (cipher.data != null) return decryptSealedCipher(cipher, key);
  if (!cipher.key) throw new Error("Missing V2 item key");
  const itemKey = await (await import("./vault-v2-crypto")).unwrapVaultKey(
    cipher.key,
    key,
  );
  if (itemKey.algorithm !== "legacy")
    throw new Error("Unsupported field-level item key");
  const opened = await decryptCipher(
    { ...cipher, key: null },
    itemKey.encKey,
    itemKey.macKey,
  );
  return { ...opened, key: cipher.key };
}

export async function decryptVaultFolder(
  folder: FolderResponse,
  key: VaultSymmetricKey,
): Promise<FolderResponse> {
  const name =
    key.algorithm === "legacy"
      ? await decryptStr(folder.name, key.encKey, key.macKey)
      : await (await import("./vault-v2-crypto")).decryptV2VaultText(
          folder.name,
          key,
        );
  return { ...folder, name };
}

export async function decryptVaultSend(
  send: EncryptedOwnedSend,
  key: VaultSymmetricKey,
): Promise<DecryptedSend> {
  if (key.algorithm === "legacy")
    return decryptOwnedSend(send, key.encKey, key.macKey);
  const secret = await (await import("./vault-v2-crypto")).decryptV2SendSecret(
    send.key,
    key,
  );
  return decryptOwnedSendWithSecret(send, secret);
}

export async function hydrateEncryptedVaultSnapshot(
  snapshot: Omit<VaultSnapshot, "accountId">,
  userKey: VaultSymmetricKey,
): Promise<HydratedVaultSnapshot> {
  const warnings: string[] = [];
  const organizationKeys = await unwrapOrganizationKeys(
    snapshot.profile,
    userKey,
    warnings,
  );

  const cipherResults = await mapConcurrent(
    snapshot.ciphers,
    async (cipher) => {
      if (!cipher.organizationId) return decryptVaultCipher(cipher, userKey);
      const keys = organizationKeys.get(cipher.organizationId);
      if (!keys) throw new Error("Organization key unavailable");
      return decryptVaultCipher(cipher, { algorithm: "legacy", ...keys });
    },
  );
  const ciphers: VaultCipher[] = [];
  let cipherFailures = 0;
  for (const [index, result] of cipherResults.entries()) {
    if (result.ok) ciphers.push(result.value);
    else {
      console.error(
        "Failed to decrypt cipher:",
        snapshot.ciphers[index].id,
        result.error,
      );
      cipherFailures += 1;
    }
  }
  if (cipherFailures)
    warnings.push(
      m.ui_vault_items_failing_integrity_checks_value_they_have_been_quarantined_from_this_(
        { value0: cipherFailures },
      ),
    );

  const folderResults = await mapConcurrent(snapshot.folders, (folder) =>
    decryptVaultFolder(folder, userKey),
  );
  const folders: FolderResponse[] = [];
  let folderFailures = 0;
  for (const [index, result] of folderResults.entries()) {
    if (result.ok) folders.push(result.value);
    else {
      console.error(
        "Failed to decrypt folder:",
        snapshot.folders[index].id,
        result.error,
      );
      folderFailures += 1;
    }
  }
  if (folderFailures)
    warnings.push(
      m.ui_folders_failing_integrity_checks_value_they_have_been_quarantined_from_this_sess(
        { value0: folderFailures },
      ),
    );

  const collections: CollectionResponse[] = [];
  let collectionFailures = 0;
  for (const collection of snapshot.collections ?? []) {
    try {
      const keys = organizationKeys.get(collection.organizationId);
      if (!keys) throw new Error("Organization key unavailable");
      collections.push({
        ...collection,
        name: await decryptStr(collection.name, keys.encKey, keys.macKey),
      });
    } catch (error) {
      console.error("Failed to decrypt collection", collection.id, error);
      collectionFailures++;
    }
  }
  if (collectionFailures)
    warnings.push(
      m.ui_collections_failing_integrity_checks_value_they_have_been_quarantined(
        { value0: collectionFailures },
      ),
    );

  const encryptedSends = snapshot.sends ?? [];
  const sendResults = await mapConcurrent(encryptedSends, (send) =>
    decryptVaultSend(send as EncryptedOwnedSend, userKey),
  );
  const sends: DecryptedSend[] = [];
  let sendFailures = 0;
  for (const result of sendResults) {
    if (result.ok) sends.push(result.value);
    else {
      console.error("Failed to decrypt Send:", result.error);
      sendFailures += 1;
    }
  }
  if (sendFailures)
    warnings.push(
      m.ui_sends_failing_integrity_checks_value_they_have_been_quarantined({
        value0: sendFailures,
      }),
    );

  return {
    ciphers: applyOrganizationAccess(ciphers, collections),
    folders,
    collections,
    organizations: snapshot.profile.organizations ?? [],
    sends,
    profile: snapshot.profile,
    syncedAt: snapshot.syncedAt,
    organizationKeys,
    warning: warnings.length ? warnings.join(" ") : null,
  };
}
