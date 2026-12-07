import { type CipherResponse, isSealedCipherData } from "@edgewarden/shared";
import type { InferRequestType } from "hono/client";
import type { AccountKeyRotationSnapshot } from "./account-key-rotation";
import { importAccountPublicKey, wrapAccountUserKey } from "./account-key-rsa";
import { encryptSealedCipher } from "./cipher-crypto";
import {
  bytesToBase64,
  deriveMasterKey,
  deriveMasterPasswordHash,
} from "./crypto";
import { rpc, rpcVoid } from "./rpc";
import { decryptVaultCipher } from "./vault-hydration";
import {
  decryptV2AccountPrivateKey,
  decryptV2PublicKey,
  decryptV2SendSecret,
  decryptV2SigningKey,
  decryptV2VaultText,
  encryptV2AccountPrivateKey,
  encryptV2PublicKey,
  encryptV2SendSecret,
  encryptV2SigningKey,
  encryptV2VaultText,
  makeV2AccountKey,
  unlockPasswordWrappedVaultKey,
  unwrapVaultKey,
  vaultCoseKeyId,
  wrapVaultKey,
  wrapVaultKeyForPassword,
  type VaultSymmetricKey,
} from "./vault-v2-crypto";

const rotation = rpc.api.accounts["key-management"]["rotate-user-account-keys"];
type Rotation = InferRequestType<typeof rotation.$post>["json"];

async function rewrapBytes(
  open: () => Promise<Uint8Array>,
  wrap: (bytes: Uint8Array) => Promise<string>,
) {
  const bytes = await open();
  try {
    return await wrap(bytes);
  } finally {
    bytes.fill(0);
  }
}

function eraseVaultKey(key: VaultSymmetricKey) {
  if (key.algorithm === "legacy") {
    key.encKey.fill(0);
    key.macKey.fill(0);
  } else key.bytes.fill(0);
}

export async function prepareV2AccountKeyRotation(
  snapshot: AccountKeyRotationSnapshot,
  currentPassword: string,
  newPassword: string,
  masterPasswordHint: string | null,
): Promise<Rotation> {
  const { account } = snapshot;
  const state = account.v2;
  if (!state || (account.kdf !== 0 && account.kdf !== 1))
    throw new Error("Unsupported V2 account settings");

  const currentMaster = await deriveMasterKey(
    currentPassword,
    account.salt,
    account,
  );
  const next = makeV2AccountKey();
  let previousKey: VaultSymmetricKey | undefined;
  let nextMaster: ArrayBuffer | undefined;
  try {
    const current = await unlockPasswordWrappedVaultKey(
      account.key,
      currentMaster,
    );
    previousKey = current;
    if (
      current.algorithm === "legacy" ||
      vaultCoseKeyId(current) !== state.userKeyId
    )
      throw new Error("The account encryption key changed. Sign in again.");
    nextMaster = await deriveMasterKey(newPassword, account.salt, account);
    const newUserKeyId = vaultCoseKeyId(next);
    const { keys } = state;
    const legacyCiphers = new Map(
      state.legacyCiphers.map((cipher) => [
        cipher.id,
        cipher as CipherResponse,
      ]),
    );
    const attachments = Map.groupBy(
      snapshot.attachments,
      (attachment) => attachment.cipher_id,
    );
    const ciphers: Rotation["accountData"]["ciphers"] = [];
    for (const cipher of snapshot.ciphers) {
      if (!cipher.key) throw new Error("A V2 vault item is missing its key");
      const storedData: unknown = JSON.parse(cipher.data).data;
      let sealed: { key: string; data: string };
      if (isSealedCipherData(storedData)) {
        const itemKey = await unwrapVaultKey(cipher.key, current);
        try {
          sealed = {
            key: await wrapVaultKey(next, itemKey),
            data: storedData,
          };
        } finally {
          eraseVaultKey(itemKey);
        }
      } else {
        const legacy = legacyCiphers.get(cipher.id);
        if (!legacy) throw new Error("Unsupported V2 vault item format");
        const opened = await decryptVaultCipher(legacy, current);
        const converted = await encryptSealedCipher(opened, next, {
          cipher: opened,
          owner: current,
        });
        if (!converted.key || !converted.data)
          throw new Error("Unable to seal vault item");
        sealed = { key: converted.key, data: converted.data };
      }
      ciphers.push({
        ...sealed,
        id: cipher.id,
        type: cipher.type,
        name: "",
        lastKnownRevisionDate: new Date(
          cipher.updated_at * 1_000,
        ).toISOString(),
        encryptedByKeyId: newUserKeyId,
        attachments2: Object.fromEntries(
          (attachments.get(cipher.id) ?? []).map(({ id, file_name, key }) => {
            if (!key)
              throw new Error("An attachment is missing its encryption key");
            return [id, { fileName: file_name, key }];
          }),
        ),
      });
    }

    const rotateCredential = async ({
      encrypted_public_key,
    }: AccountKeyRotationSnapshot["devices"][number]) => {
      const publicKey = await decryptV2PublicKey(encrypted_public_key, current);
      return {
        encryptedUserKey: await wrapAccountUserKey(
          await importAccountPublicKey(bytesToBase64(publicKey)),
          next,
        ),
        encryptedPublicKey: await encryptV2PublicKey(publicKey, next),
      };
    };

    const folders: Rotation["accountData"]["folders"] = [];
    for (const { id, name } of snapshot.folders) {
      folders.push({
        id,
        name: await encryptV2VaultText(
          await decryptV2VaultText(name, current),
          next,
        ),
      });
    }
    const sends: Rotation["accountData"]["sends"] = [];
    for (const { id, key } of snapshot.sends) {
      sends.push({
        id,
        key: await rewrapBytes(
          () => decryptV2SendSecret(key, current),
          (bytes) => encryptV2SendSecret(bytes, next),
        ),
      });
    }
    const emergencyAccessUnlockData: Rotation["accountUnlockData"]["emergencyAccessUnlockData"] =
      [];
    for (const { id, public_key } of snapshot.emergencyAccess) {
      if (!public_key)
        throw new Error("An emergency contact is missing their public key");
      emergencyAccessUnlockData.push({
        id,
        keyEncrypted: await wrapAccountUserKey(
          await importAccountPublicKey(public_key),
          next,
        ),
      });
    }
    const deviceKeyUnlockData: Rotation["accountUnlockData"]["deviceKeyUnlockData"] =
      [];
    for (const device of snapshot.devices)
      deviceKeyUnlockData.push({
        deviceId: device.id,
        ...(await rotateCredential(device)),
      });
    const passkeyUnlockData: Rotation["accountUnlockData"]["passkeyUnlockData"] =
      [];
    for (const passkey of snapshot.passkeys)
      passkeyUnlockData.push({
        id: passkey.id,
        ...(await rotateCredential(passkey)),
      });

    return {
      snapshotToken: snapshot.snapshotToken,
      oldMasterKeyAuthenticationHash: await deriveMasterPasswordHash(
        currentMaster,
        currentPassword,
      ),
      oldUserKeyId: state.userKeyId,
      newUserKeyId,
      accountKeys: {
        ...keys,
        publicKeyEncryptionKeyPair: {
          ...keys.publicKeyEncryptionKeyPair,
          wrappedPrivateKey: await rewrapBytes(
            () =>
              decryptV2AccountPrivateKey(
                keys.publicKeyEncryptionKeyPair.wrappedPrivateKey,
                current,
              ),
            (bytes) => encryptV2AccountPrivateKey(bytes, next),
          ),
        },
        signatureKeyPair: {
          ...keys.signatureKeyPair,
          wrappedSigningKey: await rewrapBytes(
            () =>
              decryptV2SigningKey(
                keys.signatureKeyPair.wrappedSigningKey,
                current,
              ),
            (bytes) => encryptV2SigningKey(bytes, next),
          ),
        },
      },
      accountUnlockData: {
        masterPasswordUnlockData: {
          kdfType: account.kdf,
          kdfIterations: account.kdfIterations,
          kdfMemory: account.kdfMemory,
          kdfParallelism: account.kdfParallelism,
          masterPasswordSalt: account.salt,
          masterPasswordHint,
          masterKeyAuthenticationHash: await deriveMasterPasswordHash(
            nextMaster,
            newPassword,
          ),
          masterKeyEncryptedUserKey: await wrapVaultKeyForPassword(
            next,
            nextMaster,
          ),
          containedKeyId: newUserKeyId,
        },
        organizationAccountRecoveryUnlockData: [],
        emergencyAccessUnlockData,
        deviceKeyUnlockData,
        passkeyUnlockData,
      },
      accountData: { ciphers, folders, sends },
    };
  } finally {
    new Uint8Array(currentMaster).fill(0);
    if (nextMaster) new Uint8Array(nextMaster).fill(0);
    if (previousKey) eraseVaultKey(previousKey);
    next.bytes.fill(0);
  }
}

export async function rotateV2AccountVaultKey(
  snapshot: AccountKeyRotationSnapshot,
  currentPassword: string,
  newPassword: string,
  masterPasswordHint: string | null,
) {
  const json = await prepareV2AccountKeyRotation(
    snapshot,
    currentPassword,
    newPassword,
    masterPasswordHint,
  );
  rpcVoid(await rotation.$post({ json }));
}
