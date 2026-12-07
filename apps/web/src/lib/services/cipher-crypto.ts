import * as m from "#lib/paraglide/messages.js";
import {
  CipherType,
  type CipherInput,
  type CipherResponse,
} from "@edgewarden/shared";
import type { VaultCipher } from "./vault-types";
import { decryptAttachmentWithItemKey } from "./attachment-crypto";
import {
  bytesToBase64,
  decryptBw,
  decryptStr,
  encryptBw,
  looksLikeCipherString,
} from "./crypto";
import type { VaultSymmetricKey } from "./vault-v2-crypto";

// ── Cipher Encryption & Decryption ──────────────────────────────────────────

async function decryptObject<T>(
  obj: T,
  encKey: Uint8Array,
  macKey: Uint8Array,
): Promise<T> {
  if (!obj || typeof obj !== "object") return obj;
  const source = obj as Record<string, unknown>;
  const decrypted: Record<string, unknown> | unknown[] = Array.isArray(obj)
    ? []
    : {};
  for (const key of Object.keys(source)) {
    const val = source[key];
    const target = decrypted as Record<string, unknown>;
    if (typeof val === "string" && looksLikeCipherString(val)) {
      target[key] = await decryptStr(val, encKey, macKey);
    } else if (val && typeof val === "object") {
      target[key] = await decryptObject(val, encKey, macKey);
    } else {
      target[key] = val;
    }
  }
  return decrypted as T;
}

async function encryptObject(
  value: unknown,
  encKey: Uint8Array,
  macKey: Uint8Array,
  keepPlaintext: (path: readonly (string | number)[]) => boolean = () => false,
  path: readonly (string | number)[] = [],
): Promise<unknown> {
  if (typeof value === "string") {
    if (keepPlaintext(path)) return value || null;
    return value
      ? encryptBw(new TextEncoder().encode(value), encKey, macKey)
      : null;
  }
  if (Array.isArray(value))
    return Promise.all(
      value.map((item, index) =>
        encryptObject(item, encKey, macKey, keepPlaintext, [...path, index]),
      ),
    );
  if (value && typeof value === "object") {
    const encrypted: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value))
      encrypted[key] = await encryptObject(
        child,
        encKey,
        macKey,
        keepPlaintext,
        [...path, key],
      );
    return encrypted;
  }
  return value;
}

function isPlaintextLoginMetadata(path: readonly (string | number)[]): boolean {
  const field = path.at(-1);
  return field === "passwordRevisionDate" || field === "creationDate";
}

function isPlaintextPasswordHistoryMetadata(
  path: readonly (string | number)[],
): boolean {
  return path.at(-1) === "lastUsedDate";
}

export async function decryptCipher(
  cipher: CipherResponse,
  userEncKey: Uint8Array,
  userMacKey: Uint8Array,
): Promise<VaultCipher> {
  if (cipher.data != null)
    return decryptSealedCipher(cipher, {
      algorithm: "legacy",
      encKey: userEncKey,
      macKey: userMacKey,
    });
  if (cipher.name === null)
    throw new Error(m.ui_v2_requires_bitwarden_client());
  let encKey = userEncKey;
  let macKey = userMacKey;

  if (cipher.key && looksLikeCipherString(cipher.key)) {
    const rawKey = await decryptBw(cipher.key, userEncKey, userMacKey);
    if (rawKey.length < 64) throw new Error("Invalid cipher key");
    encKey = rawKey.slice(0, 32);
    macKey = rawKey.slice(32, 64);
  }

  const decrypted = { ...cipher } as unknown as Record<string, unknown>;

  if (cipher.name && looksLikeCipherString(cipher.name)) {
    decrypted.name = await decryptStr(cipher.name, encKey, macKey);
  }
  if (cipher.notes && looksLikeCipherString(cipher.notes)) {
    decrypted.notes = await decryptStr(cipher.notes, encKey, macKey);
  }

  if (cipher.login) {
    decrypted.login = await decryptObject(cipher.login, encKey, macKey);
  }
  if (cipher.card) {
    decrypted.card = await decryptObject(cipher.card, encKey, macKey);
  }
  if (cipher.identity) {
    decrypted.identity = await decryptObject(cipher.identity, encKey, macKey);
  }
  if (cipher.secureNote) {
    decrypted.secureNote = await decryptObject(
      cipher.secureNote,
      encKey,
      macKey,
    );
  }
  if (cipher.sshKey)
    decrypted.sshKey = await decryptObject(cipher.sshKey, encKey, macKey);
  if (cipher.bankAccount)
    decrypted.bankAccount = await decryptObject(
      cipher.bankAccount,
      encKey,
      macKey,
    );
  if (cipher.driversLicense)
    decrypted.driversLicense = await decryptObject(
      cipher.driversLicense,
      encKey,
      macKey,
    );
  if (cipher.passport)
    decrypted.passport = await decryptObject(cipher.passport, encKey, macKey);
  if (cipher.attachments?.length) {
    decrypted.attachments = await Promise.all(
      cipher.attachments.map((attachment) =>
        decryptAttachmentWithItemKey(
          attachment,
          { enc: encKey, mac: macKey },
          { enc: userEncKey, mac: userMacKey },
        ),
      ),
    );
  }
  if (cipher.fields) {
    decrypted.fields = await decryptObject(cipher.fields, encKey, macKey);
  }
  if (cipher.passwordHistory) {
    decrypted.passwordHistory = await decryptObject(
      cipher.passwordHistory,
      encKey,
      macKey,
    );
  }

  return decrypted as unknown as VaultCipher;
}

const sealedCipherTypes = {
  login: CipherType.Login,
  secureNote: CipherType.SecureNote,
  card: CipherType.Card,
  identity: CipherType.Identity,
  sshKey: CipherType.SshKey,
  bankAccount: CipherType.BankAccount,
  driversLicense: CipherType.DriversLicense,
  passport: CipherType.Passport,
};

export async function encryptSealedCipher(
  cipher: PlainCipherInput,
  owner: VaultSymmetricKey,
  existing?: { cipher: VaultCipher; owner: VaultSymmetricKey },
): Promise<CipherInput> {
  const { sealVaultItem, vaultCoseKeyId } = await import("./vault-v2-crypto");
  const entry = Object.entries(sealedCipherTypes).find(
    ([, type]) => type === cipher.type,
  );
  if (!entry) throw new Error("Unsupported sealed vault item type");
  const type = entry[0] as keyof typeof sealedCipherTypes;
  const typeData: Record<string, unknown> = { ...cipher[type], type };
  if (type === "secureNote")
    typeData.secureNoteType = cipher.secureNote?.type ?? 0;
  if (
    type === "login" &&
    (!Array.isArray(typeData.uris) || !typeData.uris.length) &&
    typeof typeData.uri === "string"
  )
    typeData.uris = [{ uri: typeData.uri, match: null }];
  if (type === "login" && !typeData.httpAuthenticationEnabled)
    typeData.httpAuthenticationEnabled = false;
  if (type === "sshKey") {
    for (const field of ["privateKey", "publicKey", "fingerprint"]) {
      typeData[field] ??= "";
      if (typeof typeData[field] !== "string")
        throw new Error(m.ui_type_specific_data_must_be_valid_json());
    }
  }
  const fields = cipher.fields?.map((field) => {
    const previous = existing?.cipher.fields?.find(
      (candidate) =>
        candidate.name === field.name && candidate.type === field.type,
    );
    return { ...previous, ...field };
  });
  const sealed = await sealVaultItem(
    {
      name: cipher.name,
      notes: cipher.notes ?? null,
      typeData,
      fields: fields ?? [],
      passwordHistory:
        cipher.passwordHistory ?? existing?.cipher.passwordHistory ?? [],
    },
    owner,
    existing?.cipher.key
      ? { wrappedKey: existing.cipher.key, owner: existing.owner }
      : undefined,
  );
  // Send only unencrypted routing metadata beside the authenticated envelope.
  return {
    ...sealed,
    name: "",
    type: cipher.type,
    folderId: cipher.folderId ?? null,
    organizationId: cipher.organizationId ?? null,
    collectionIds: cipher.collectionIds ?? [],
    favorite: cipher.favorite,
    reprompt: cipher.reprompt ?? existing?.cipher.reprompt,
    lastKnownRevisionDate: existing?.cipher.revisionDate,
    ...(owner.algorithm === "legacy" || cipher.organizationId
      ? {}
      : {
          encryptedByKeyId: vaultCoseKeyId(owner),
        }),
  };
}

export async function decryptSealedCipher(
  cipher: CipherResponse,
  accountKey: VaultSymmetricKey,
): Promise<VaultCipher> {
  if (!cipher.key || !cipher.data) throw new Error("Missing sealed vault item");
  const { decryptSealedVaultItem, unwrapVaultKey } = await import(
    "./vault-v2-crypto"
  );
  const itemKey = await unwrapVaultKey(cipher.key, accountKey);
  const value = await decryptSealedVaultItem(cipher.data, itemKey);
  if (
    !value ||
    typeof value !== "object" ||
    !("version" in value) ||
    value.version !== "1" ||
    !("content" in value)
  )
    throw new Error("Unsupported vault item format");
  const content = value.content as {
    name?: unknown;
    notes?: unknown;
    typeData?: Record<string, unknown>;
    fields?: VaultCipher["fields"];
    passwordHistory?: VaultCipher["passwordHistory"];
  } | null;
  const type = content?.typeData?.type;
  if (
    !content ||
    typeof content.name !== "string" ||
    (content.notes != null && typeof content.notes !== "string") ||
    typeof type !== "string" ||
    !Object.hasOwn(sealedCipherTypes, type) ||
    sealedCipherTypes[type as keyof typeof sealedCipherTypes] !== cipher.type ||
    (content.fields !== undefined && !Array.isArray(content.fields)) ||
    (content.passwordHistory !== undefined &&
      !Array.isArray(content.passwordHistory))
  )
    throw new Error("Invalid sealed vault item data");

  const { type: _type, ...specific } = content.typeData!;
  if (type === "secureNote") specific.type = specific.secureNoteType;
  if (itemKey.algorithm !== "legacy" && cipher.attachments?.length)
    throw new Error("Unsupported vault attachment key");
  const attachments =
    itemKey.algorithm === "legacy" && cipher.attachments
      ? await Promise.all(
          cipher.attachments.map((attachment) =>
            decryptAttachmentWithItemKey(
              attachment,
              { enc: itemKey.encKey, mac: itemKey.macKey },
              accountKey.algorithm === "legacy"
                ? { enc: accountKey.encKey, mac: accountKey.macKey }
                : undefined,
            ),
          ),
        )
      : null;
  return {
    ...cipher,
    type: cipher.type as VaultCipher["type"],
    name: content.name,
    notes: content.notes ?? null,
    fields: content.fields ?? null,
    passwordHistory: content.passwordHistory ?? null,
    login: null,
    card: null,
    identity: null,
    [type]: specific,
    attachments,
  };
}

export interface PlainCipherInput extends Record<string, unknown> {
  type: number;
  name: string;
  notes?: string | null;
  favorite?: boolean;
  reprompt?: number;
  folderId?: string | null;
  organizationId?: string | null;
  collectionIds?: string[];
  key?: string | null;
  login?: Record<string, unknown> | null;
  card?: Record<string, unknown> | null;
  identity?: Record<string, unknown> | null;
  secureNote?: Record<string, unknown> | null;
  sshKey?: Record<string, unknown> | null;
  bankAccount?: Record<string, unknown> | null;
  driversLicense?: Record<string, unknown> | null;
  passport?: Record<string, unknown> | null;
  fields?: Array<Record<string, unknown>> | null;
  passwordHistory?: Array<Record<string, unknown>> | null;
}

export async function rewrapCipherKey(
  wrappedKey: string,
  sourceEncKey: Uint8Array,
  sourceMacKey: Uint8Array,
  targetEncKey: Uint8Array,
  targetMacKey: Uint8Array,
): Promise<string> {
  const rawKey = await decryptBw(wrappedKey, sourceEncKey, sourceMacKey);
  if (rawKey.length < 64) throw new Error("Invalid cipher key");
  return encryptBw(rawKey, targetEncKey, targetMacKey);
}

export async function encryptCipher<T extends PlainCipherInput>(
  fields: T,
  userEncKey: Uint8Array,
  userMacKey: Uint8Array,
  { preserveUnkeyed = false }: { preserveUnkeyed?: boolean } = {},
): Promise<T & CipherInput> {
  let encKey = userEncKey;
  let macKey = userMacKey;
  let wrappedKey = fields.key || null;

  if (wrappedKey && looksLikeCipherString(wrappedKey)) {
    const rawKey = await decryptBw(wrappedKey, userEncKey, userMacKey);
    if (rawKey.length < 64) throw new Error("Invalid cipher key");
    encKey = rawKey.slice(0, 32);
    macKey = rawKey.slice(32, 64);
  }

  if (!wrappedKey && !preserveUnkeyed) {
    const itemRawKey = crypto.getRandomValues(new Uint8Array(64));
    encKey = itemRawKey.slice(0, 32);
    macKey = itemRawKey.slice(32, 64);
    wrappedKey = await encryptBw(itemRawKey, userEncKey, userMacKey);
  }

  const encoder = new TextEncoder();
  const nameCipher = await encryptBw(
    encoder.encode(fields.name.trim()),
    encKey,
    macKey,
  );
  const notesCipher = fields.notes?.trim()
    ? await encryptBw(encoder.encode(fields.notes.trim()), encKey, macKey)
    : null;

  const payload: CipherInput = {
    type: fields.type,
    name: nameCipher,
    notes: notesCipher,
    favorite: fields.favorite,
    reprompt: fields.reprompt,
    folderId: fields.folderId,
    organizationId: fields.organizationId ?? null,
    collectionIds: fields.collectionIds ?? [],
    key: wrappedKey,
  };

  let login = fields.login;
  if (login && Array.isArray(login.uris)) {
    login = {
      ...login,
      uris: await Promise.all(
        login.uris.map(async (entry) => {
          if (!entry || typeof entry.uri !== "string") return entry;
          // Bitwarden validates keyed items against the encrypted SHA-256 URI hash.
          const hash = await crypto.subtle.digest(
            "SHA-256",
            encoder.encode(entry.uri),
          );
          return { ...entry, uriChecksum: bytesToBase64(new Uint8Array(hash)) };
        }),
      ),
    };
  }

  const typeData =
    fields.type === 1
      ? ["login", login]
      : fields.type === 2
        ? ["secureNote", fields.secureNote ?? {}]
        : fields.type === 3
          ? ["card", fields.card]
          : fields.type === 4
            ? ["identity", fields.identity]
            : fields.type === 5
              ? ["sshKey", fields.sshKey]
              : fields.type === 6
                ? ["bankAccount", fields.bankAccount]
                : fields.type === 7
                  ? ["driversLicense", fields.driversLicense]
                  : fields.type === 8
                    ? ["passport", fields.passport]
                    : null;
  if (typeData?.[1])
    (payload as Record<string, unknown>)[typeData[0] as string] =
      await encryptObject(
        typeData[1],
        encKey,
        macKey,
        typeData[0] === "login" ? isPlaintextLoginMetadata : undefined,
      );
  if (fields.fields?.length)
    payload.fields = (await encryptObject(
      fields.fields,
      encKey,
      macKey,
    )) as NonNullable<CipherInput["fields"]>;
  if (fields.passwordHistory?.length)
    payload.passwordHistory = (await encryptObject(
      fields.passwordHistory,
      encKey,
      macKey,
      isPlaintextPasswordHistoryMetadata,
    )) as NonNullable<CipherInput["passwordHistory"]>;

  return payload as T & CipherInput;
}
