import type { InferRequestType, InferResponseType } from "hono/client";
import { decryptAttachmentWithItemKey } from "./attachment-crypto";
import {
  bytesToBase64,
  decryptBw,
  deriveLegacyUserKeyId,
  deriveMasterKey,
  deriveMasterPasswordHash,
  encryptBw,
  encryptStr,
  hkdfExpand,
  looksLikeCipherString,
} from "./crypto";
import { wrapOrganizationKey } from "./organization-crypto";
import { rpc, rpcVoid } from "./rpc";

const rotation = rpc.api.edgewarden.accounts["key-rotation"];
export type AccountKeyRotationSnapshot = InferResponseType<
  typeof rotation.$get,
  200
>;
type Snapshot = AccountKeyRotationSnapshot;
type Rotation = InferRequestType<typeof rotation.$post>["json"];

async function masterWrapKeys(key: ArrayBuffer) {
  const raw = new Uint8Array(key);
  return {
    encKey: await hkdfExpand(raw, "enc", 32),
    macKey: await hkdfExpand(raw, "mac", 32),
  };
}

function splitKey(raw: Uint8Array) {
  if (raw.length !== 64) throw new Error("Invalid account key length");
  return { encKey: raw.subarray(0, 32), macKey: raw.subarray(32, 64) };
}

export async function prepareAccountKeyRotation(
  snapshot: Snapshot,
  currentPassword: string,
  newPassword: string,
  masterPasswordHint?: string | null,
): Promise<Rotation> {
  const { account } = snapshot;
  const currentMaster = await deriveMasterKey(
    currentPassword,
    account.salt,
    account,
  );
  const currentWrap = await masterWrapKeys(currentMaster);
  const current = splitKey(
    await decryptBw(account.key, currentWrap.encKey, currentWrap.macKey),
  );
  const nextRaw = crypto.getRandomValues(new Uint8Array(64));
  const next = splitKey(nextRaw);
  const nextMaster = await deriveMasterKey(newPassword, account.salt, account);
  const nextWrap = await masterWrapKeys(nextMaster);

  const rewrap = async (value: string) =>
    encryptBw(
      await decryptBw(value, current.encKey, current.macKey),
      next.encKey,
      next.macKey,
    );
  const rewrapOptional = (value: string | null) =>
    value === null ? null : rewrap(value);
  const rewrapIfEncrypted = (value: string) =>
    looksLikeCipherString(value) ? rewrap(value) : value;

  async function rotateFields(value: unknown): Promise<unknown> {
    if (typeof value === "string") return rewrapIfEncrypted(value);
    if (Array.isArray(value)) return Promise.all(value.map(rotateFields));
    if (value && typeof value === "object") {
      return Object.fromEntries(
        await Promise.all(
          Object.entries(value).map(async ([field, entry]) => [
            field,
            await rotateFields(entry),
          ]),
        ),
      );
    }
    return value;
  }

  const rewrapJson = async (value: string) =>
    JSON.stringify(await rotateFields(JSON.parse(value)));
  const rewrapOptionalJson = (value: string | null) =>
    value === null ? null : rewrapJson(value);
  const itemKeys = new Map(
    snapshot.ciphers.map((cipher) => [cipher.id, cipher.key]),
  );

  async function rotateCredential(entry: Snapshot["devices"][number]) {
    if (
      entry.encrypted_user_key?.split(".", 1)[0] !== "4" ||
      !entry.encrypted_public_key
    )
      throw new Error("This device or passkey uses an unsupported key format");
    const publicKey = await decryptBw(
      entry.encrypted_public_key,
      current.encKey,
      current.macKey,
    );
    return {
      id: entry.id,
      encryptedUserKey: await wrapOrganizationKey(
        next,
        bytesToBase64(publicKey),
      ),
      encryptedPublicKey: await encryptBw(publicKey, next.encKey, next.macKey),
    };
  }

  return {
    snapshotToken: snapshot.snapshotToken,
    masterPasswordHash: await deriveMasterPasswordHash(
      currentMaster,
      currentPassword,
    ),
    newMasterPasswordHash: await deriveMasterPasswordHash(
      nextMaster,
      newPassword,
    ),
    newUserKeyId: await deriveLegacyUserKeyId(nextRaw),
    masterKeyWrappedUserKey: await encryptBw(
      nextRaw,
      nextWrap.encKey,
      nextWrap.macKey,
    ),
    encryptedPrivateKey: await rewrapOptional(account.privateKey),
    masterPasswordHint,
    ciphers: await Promise.all(
      snapshot.ciphers.map(async (cipher) => ({
        id: cipher.id,
        key: await rewrapOptional(cipher.key),
        name: cipher.key ? cipher.name : await rewrapIfEncrypted(cipher.name),
        notes:
          cipher.key || cipher.notes === null
            ? cipher.notes
            : await rewrapIfEncrypted(cipher.notes),
        data: cipher.key ? cipher.data : await rewrapJson(cipher.data),
        fields: cipher.key
          ? cipher.fields
          : await rewrapOptionalJson(cipher.fields),
        passwordHistory: cipher.key
          ? cipher.password_history
          : await rewrapOptionalJson(cipher.password_history),
      })),
    ),
    folders: await Promise.all(
      snapshot.folders.map(async (folder) => ({
        id: folder.id,
        name: await rewrapIfEncrypted(folder.name),
      })),
    ),
    sends: await Promise.all(
      snapshot.sends.map(async (send) => ({
        id: send.id,
        key: await rewrap(send.key),
      })),
    ),
    attachments: await Promise.all(
      snapshot.attachments.map(async (attachment) => {
        if (!attachment.key)
          throw new Error("An attachment is missing its encryption key");
        const itemKey = itemKeys.get(attachment.cipher_id);
        const previous = itemKey
          ? splitKey(await decryptBw(itemKey, current.encKey, current.macKey))
          : current;
        const destination = itemKey ? previous : next;
        const { fileName } = await decryptAttachmentWithItemKey(
          { fileName: attachment.file_name, key: attachment.key },
          { enc: previous.encKey, mac: previous.macKey },
        );
        return {
          id: attachment.id,
          key: itemKey ? attachment.key : await rewrap(attachment.key),
          fileName: await encryptStr(
            fileName,
            destination.encKey,
            destination.macKey,
          ),
        };
      }),
    ),
    emergencyAccess: await Promise.all(
      snapshot.emergencyAccess.map(async (grant) => {
        if (!grant.public_key)
          throw new Error("An emergency contact is missing their public key");
        return {
          id: grant.id,
          key: await wrapOrganizationKey(next, grant.public_key),
        };
      }),
    ),
    devices: await Promise.all(snapshot.devices.map(rotateCredential)),
    passkeys: await Promise.all(snapshot.passkeys.map(rotateCredential)),
  };
}

export async function rotateAccountVaultKey(
  currentPassword: string,
  newPassword: string,
  masterPasswordHint: string | null,
  uploadsPendingMessage: string,
) {
  const response = await rotation.$get();
  if (response.status !== 200) throw new Error((await response.json()).message);
  const snapshot = await response.json();
  if (snapshot.pendingUploads) throw new Error(uploadsPendingMessage);
  if (snapshot.account.v2) {
    const { rotateV2AccountVaultKey } = await import(
      "./v2-account-key-rotation"
    );
    await rotateV2AccountVaultKey(
      snapshot,
      currentPassword,
      newPassword,
      masterPasswordHint,
    );
    return;
  }
  const json = await prepareAccountKeyRotation(
    snapshot,
    currentPassword,
    newPassword,
    masterPasswordHint,
  );
  rpcVoid(await rotation.$post({ json }));
}
