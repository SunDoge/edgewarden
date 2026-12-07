import { isSealedCipherData } from "@edgewarden/shared";
import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { type Kysely, type NotNull, sql } from "kysely";
import * as v from "valibot";
import type { HonoEnv } from "../env";
import { factory } from "../http/factory";
import { redactedValidationHook } from "../middleware/validation";
import {
  type OfficialPasswordRotation,
  OfficialPasswordRotationSchema,
  OfficialIndependentRotationSchema,
  V2AccountCryptoStateSchema,
  type V2UpgradeToken,
  type V2RotationKeys,
} from "../schemas/account-key-rotation";
import {
  notifyAccountKeyUpgrade,
  notifyAccountLogout,
} from "../services/account-logout";
import { auditEventInsertQuery, auditRequestMetadata } from "../services/audit";
import {
  hashPasswordServer,
  sessionIdentityQuery,
  verifyPassword,
} from "../services/auth";
import {
  buildCipherData,
  cipherToResponse,
} from "../services/ciphers/presentation";
import {
  constantTimeCredentialEqual,
  keyedCredentialHash,
} from "../services/credential-protection";
import {
  conditionalRefreshTokenDeletionQuery,
  conditionalUserRevisionQuery,
} from "../services/db/batch";
import type { DB } from "../types/db";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

const key = v.pipe(v.string(), v.minLength(1));
const optionalKey = v.nullable(key);
const json = v.pipe(
  v.string(),
  v.check((value) => {
    try {
      const parsed = JSON.parse(value);
      return parsed !== null && typeof parsed === "object";
    } catch {
      return false;
    }
  }, "Invalid encrypted data"),
);
const id = v.pipe(key, v.maxLength(100));
const rewrappedKey = v.object({ id, key });
const credentialKeys = v.object({
  id,
  encryptedUserKey: key,
  encryptedPublicKey: key,
});
const rotationSchema = v.object({
  snapshotToken: v.pipe(v.string(), v.maxLength(128)),
  masterPasswordHash: v.pipe(key, v.maxLength(4096)),
  newMasterPasswordHash: v.pipe(key, v.maxLength(4096)),
  newUserKeyId: v.pipe(v.string(), v.regex(/^[0-9a-f]{32}$/)),
  masterKeyWrappedUserKey: key,
  encryptedPrivateKey: optionalKey,
  masterPasswordHint: v.optional(
    v.nullable(v.pipe(v.string(), v.maxLength(1000))),
  ),
  ciphers: v.array(
    v.object({
      id,
      key: optionalKey,
      name: key,
      notes: v.nullable(v.string()),
      data: json,
      fields: v.nullable(json),
      passwordHistory: v.nullable(json),
    }),
  ),
  folders: v.array(v.object({ id, name: key })),
  sends: v.array(rewrappedKey),
  attachments: v.array(
    v.object({ id, key: optionalKey, fileName: v.optional(key) }),
  ),
  emergencyAccess: v.array(rewrappedKey),
  devices: v.array(credentialKeys),
  passkeys: v.array(credentialKeys),
});

function emergencyAccessRotationQuery(db: Kysely<DB>, userId: string) {
  return db
    .selectFrom("emergency_access as access")
    .innerJoin("users as grantee", "grantee.id", "access.grantee_id")
    .where("access.grantor_id", "=", userId)
    .where("access.key_encrypted", "is not", null)
    .orderBy("access.id");
}

function deviceRotationQuery(db: Kysely<DB>, userId: string) {
  return db
    .selectFrom("devices")
    .select(["id", "encrypted_user_key", "encrypted_public_key"])
    .where("user_id", "=", userId)
    .where("encrypted_user_key", "!=", "")
    .where("encrypted_public_key", "!=", "")
    .where("encrypted_private_key", "!=", "")
    .orderBy("id")
    .$narrowType<{
      encrypted_public_key: NotNull;
      encrypted_user_key: NotNull;
    }>();
}

function passkeyRotationQuery(db: Kysely<DB>, userId: string) {
  return db
    .selectFrom("webauthn_credentials")
    .select(["id", "encrypted_user_key", "encrypted_public_key"])
    .where("user_id", "=", userId)
    .where("purpose", "=", "login")
    .where("supports_prf", "=", 1)
    .where("encrypted_user_key", "!=", "")
    .where("encrypted_public_key", "!=", "")
    .where("encrypted_private_key", "!=", "")
    .orderBy("id")
    .$narrowType<{
      encrypted_public_key: NotNull;
      encrypted_user_key: NotNull;
    }>();
}

export const getKeyRotationData = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const userId = c.get("user").id;
  const [emergency, devices, passkeys] = await c
    .get("dbDialect")
    .batch([
      emergencyAccessRotationQuery(db, userId)
        .select([
          "access.id",
          "grantee.id as grantee_id",
          "grantee.name",
          "grantee.email",
          "grantee.public_key",
        ])
        .where("grantee.public_key", "!=", "")
        .$narrowType<{ public_key: NotNull }>(),
      deviceRotationQuery(db, userId),
      passkeyRotationQuery(db, userId),
    ]);
  const credentialData = (
    rows: typeof devices.rows,
    object: "trustedDeviceKeyData" | "passkeyKeyData",
  ) =>
    rows.map((row) => ({
      id: row.id,
      encryptedPublicKey: row.encrypted_public_key,
      encryptedUserKey: row.encrypted_user_key,
      object,
    }));
  c.header("Cache-Control", "private, no-store");
  return c.json({
    object: "keyRotationData",
    organizationPasswordResetKeyData: [],
    emergencyAccessKeyData: emergency.rows.map((row) => ({
      id: row.id,
      granteeId: row.grantee_id,
      granteeName: row.name,
      granteeEmail: row.email,
      publicKey: row.public_key,
      object: "emergencyAccessKeyData",
    })),
    trustedDeviceKeyData: credentialData(devices.rows, "trustedDeviceKeyData"),
    passkeyKeyData: credentialData(passkeys.rows, "passkeyKeyData"),
  });
});

async function readRotationSnapshot(c: Context<HonoEnv>, timestamp: number) {
  const db = c.get("db");
  const userId = c.get("user").id;
  const encryptedCiphers = db
    .selectFrom("ciphers")
    .where("user_id", "=", userId)
    .where("org_id", "is", null)
    .where((eb) =>
      eb.or([eb("purge_after", "is", null), eb("purge_after", ">", timestamp)]),
    );
  const ownedCipherIds = encryptedCiphers.select("id");
  const [
    account,
    revisions,
    ciphers,
    folders,
    sends,
    attachments,
    emergency,
    devices,
    passkeys,
    uploads,
  ] = await c
    .get("dbDialect")
    .batch([
      db
        .selectFrom("users")
        .where("id", "=", userId)
        .select([
          "email",
          "master_password_salt",
          "master_password_hint",
          "kdf_type",
          "kdf_iterations",
          "kdf_memory",
          "kdf_parallelism",
          "key",
          "private_key",
          "public_key",
          "security_stamp",
          "account_key_rotation_id",
          "user_key_id",
          "security_state",
          "security_version",
          "signature_algorithm",
          "wrapped_signing_key",
          "verifying_key",
          "signed_public_key",
          "v2_upgrade_token",
          "status",
          "deletion_requested_at",
          "updated_at",
        ]),
      db
        .selectFrom("user_revisions")
        .select("revision_date")
        .where("user_id", "=", userId),
      encryptedCiphers.selectAll().orderBy("id"),
      db
        .selectFrom("folders")
        .select(["id", "name", "updated_at"])
        .where("user_id", "=", userId)
        .orderBy("id"),
      db
        .selectFrom("sends")
        .select(["id", "key", "updated_at"])
        .where("user_id", "=", userId)
        .where("deletion_date", ">", timestamp)
        .orderBy("id"),
      db
        .selectFrom("attachments")
        .select(["id", "cipher_id", "key", "file_name"])
        .where("cipher_id", "in", ownedCipherIds)
        .where("deleted_at", "is", null)
        .orderBy("id"),
      emergencyAccessRotationQuery(db, userId).select([
        "access.id",
        "access.key_encrypted",
        "grantee.public_key",
        "grantee.email",
      ]),
      deviceRotationQuery(db, userId),
      passkeyRotationQuery(db, userId),
      db
        .selectFrom("attachment_uploads")
        .select("id")
        .where("cipher_id", "in", ownedCipherIds)
        .where("expires_at", ">", timestamp)
        .limit(1),
    ]);
  const user = account.rows[0];
  if (
    !user ||
    user.status !== "active" ||
    user.deletion_requested_at !== null ||
    user.security_stamp !== c.get("user").security_stamp ||
    user.account_key_rotation_id !== c.get("user").account_key_rotation_id
  )
    return null;
  return {
    user,
    revision: revisions.rows[0]?.revision_date ?? 0,
    ciphers: ciphers.rows,
    folders: folders.rows,
    sends: sends.rows,
    attachments: attachments.rows,
    emergencyAccess: emergency.rows,
    devices: devices.rows,
    passkeys: passkeys.rows,
    pendingUploads: uploads.rows.length > 0,
  };
}

type Snapshot = NonNullable<Awaited<ReturnType<typeof readRotationSnapshot>>>;

function snapshotToken(c: Context<HonoEnv>, snapshot: Snapshot) {
  return keyedCredentialHash(c.env.JWT_SECRET, [
    "account-key-rotation",
    c.get("user").id,
    JSON.stringify(snapshot),
  ]);
}

function hasV2RotationState(snapshot: Snapshot) {
  return (
    snapshot.user.security_state ||
    snapshot.user.signed_public_key ||
    snapshot.user.v2_upgrade_token ||
    snapshot.user.private_key?.startsWith("7.")
  );
}

function readV2RotationAccount({ user, ciphers }: Snapshot) {
  const keys = v.safeParse(V2AccountCryptoStateSchema, {
    publicKeyEncryptionKeyPair: {
      publicKey: user.public_key,
      signedPublicKey: user.signed_public_key,
      wrappedPrivateKey: user.private_key,
    },
    signatureKeyPair: {
      signatureAlgorithm: user.signature_algorithm,
      verifyingKey: user.verifying_key,
      wrappedSigningKey: user.wrapped_signing_key,
    },
    securityState: {
      securityState: user.security_state,
      securityVersion: user.security_version,
    },
  });
  if (!keys.success || !user.user_key_id) return null;
  return {
    userKeyId: user.user_key_id,
    keys: keys.output,
    legacyCiphers: ciphers.flatMap((cipher) =>
      isSealedCipherData(JSON.parse(cipher.data).data)
        ? []
        : [
            {
              ...cipherToResponse(cipher, [], [], undefined, "cipher"),
              attachments: null,
              object: "cipher" as const,
            },
          ],
    ),
  };
}

export const getAccountKeyRotation = factory.createHandlers(async (c) => {
  const snapshot = await readRotationSnapshot(c, now());
  if (!snapshot)
    return c.json(
      { message: "Account changed. Sign in again.", Object: "error" },
      409,
    );
  const { user, revision: _revision, ciphers, ...records } = snapshot;
  const needsV2Account = hasV2RotationState(snapshot);
  const v2Account = needsV2Account ? readV2RotationAccount(snapshot) : null;
  if (needsV2Account && !v2Account)
    return c.json(
      { message: "The account is missing V2 key material.", Object: "error" },
      409,
    );
  c.header("Cache-Control", "private, no-store");
  return c.json(
    {
      ...records,
      ciphers: ciphers.map(
        ({
          id,
          type,
          key,
          name,
          notes,
          data,
          fields,
          password_history,
          updated_at,
        }) => ({
          id,
          type,
          key,
          name,
          notes,
          data,
          fields,
          password_history,
          updated_at,
        }),
      ),
      account: {
        email: user.email,
        salt: user.master_password_salt ?? user.email,
        kdf: user.kdf_type,
        kdfIterations: user.kdf_iterations,
        kdfMemory: user.kdf_memory,
        kdfParallelism: user.kdf_parallelism,
        key: user.key,
        privateKey: user.private_key,
        ...(v2Account ? { v2: v2Account } : {}),
      },
      snapshotToken: await snapshotToken(c, snapshot),
    },
    200,
  );
});

function sameIds(
  updates: readonly { id: string }[],
  records: readonly { id: string }[],
) {
  if (updates.length !== records.length) return false;
  const listed = new Set(updates.map(({ id }) => id));
  return (
    listed.size === updates.length && records.every(({ id }) => listed.has(id))
  );
}

type RotationData = Omit<
  v.InferOutput<typeof rotationSchema>,
  | "snapshotToken"
  | "masterPasswordHash"
  | "newUserKeyId"
  | "newMasterPasswordHash"
> & {
  newUserKeyId: string | null;
  newMasterPasswordHash: string | null;
  v2Keys?: V2RotationKeys;
  upgradeToken?: V2UpgradeToken | null;
};

function validRotationMaterial(
  request: RotationData,
  current: Snapshot,
  legacyClient: boolean,
) {
  const itemKeys = new Map(current.ciphers.map(({ id, key }) => [id, key]));
  const ciphers = new Map(current.ciphers.map((cipher) => [cipher.id, cipher]));
  for (const update of request.ciphers) {
    const previous = ciphers.get(update.id)!;
    if (legacyClient) {
      if (
        (previous.key && !update.key) ||
        (update.key && update.key === previous.key) ||
        (!update.key && update.name === previous.name)
      )
        return false;
      continue;
    }
    if (previous.key === null) {
      if (update.key !== null) return false;
      continue;
    }
    if (
      !update.key ||
      update.key === previous.key ||
      update.name !== previous.name ||
      update.notes !== previous.notes ||
      update.data !== previous.data ||
      update.fields !== previous.fields ||
      update.passwordHistory !== previous.password_history
    )
      return false;
  }
  const attachmentKeys = new Map(
    current.attachments.map((attachment) => [attachment.id, attachment]),
  );
  for (const { id, key, fileName } of request.attachments) {
    const previous = attachmentKeys.get(id)!;
    const hasItemKey = Boolean(itemKeys.get(previous.cipher_id));
    if (
      !previous.key ||
      !key ||
      (!hasItemKey &&
        (previous.key === key ||
          !fileName ||
          previous.file_name === fileName)) ||
      (hasItemKey && !legacyClient && previous.key !== key)
    )
      return false;
  }
  for (const group of ["devices", "passkeys"] as const) {
    const previousKeys = new Map(current[group].map((row) => [row.id, row]));
    for (const entry of request[group]) {
      const previous = previousKeys.get(entry.id)!;
      if (
        entry.encryptedUserKey === previous.encrypted_user_key ||
        entry.encryptedPublicKey === previous.encrypted_public_key
      )
        return false;
    }
  }
  const sendKeys = new Map(current.sends.map(({ id, key }) => [id, key]));
  const emergencyKeys = new Map(
    current.emergencyAccess.map(({ id, key_encrypted }) => [id, key_encrypted]),
  );
  return (
    request.sends.every(({ id, key }) => key !== sendKeys.get(id)) &&
    request.emergencyAccess.every(
      ({ id, key }) => key !== emergencyKeys.get(id),
    )
  );
}

export const rotateAccountKey = factory.createHandlers(
  vValidator("json", rotationSchema, redactedValidationHook),
  async (c) => {
    const request = c.req.valid("json");
    const actor = c.get("user");
    if (
      !(await verifyPassword(
        request.masterPasswordHash,
        actor.master_password_hash,
        actor.email,
      ))
    )
      return errorResponse("Current password is incorrect.", 400);
    const timestamp = now();
    const current = await readRotationSnapshot(c, timestamp);
    if (
      !current ||
      hasV2RotationState(current) ||
      current.pendingUploads ||
      !constantTimeCredentialEqual(
        request.snapshotToken,
        await snapshotToken(c, current),
      )
    ) {
      return errorResponse(
        "The vault changed or still has an attachment upload in progress. Reload the rotation data.",
        409,
      );
    }
    return commitRotation(c, current, request, timestamp);
  },
);

export const rotateOfficialPasswordKey = factory.createHandlers(
  vValidator("json", OfficialPasswordRotationSchema, redactedValidationHook),
  async (c) => {
    const body = c.req.valid("json");
    const actor = c.get("user");
    if (
      !(await verifyPassword(
        body.oldMasterKeyAuthenticationHash,
        actor.master_password_hash,
        actor.email,
      ))
    )
      return errorResponse("Current password is incorrect.", 400);

    const { accountKeys, accountUnlockData } = body;
    const master = accountUnlockData.masterPasswordUnlockData;
    const v2Keys =
      accountKeys.securityState && accountKeys.signatureKeyPair
        ? accountKeys
        : undefined;
    const rsa = accountKeys.publicKeyEncryptionKeyPair;
    return applyOfficialRotation(c, {
      ...body,
      unlockData: accountUnlockData,
      unlock: {
        kdfType: master.kdfType,
        iterations: master.kdfIterations,
        memory: master.kdfMemory,
        parallelism: master.kdfParallelism,
        salt: master.masterPasswordSalt ?? master.email,
        key: master.masterKeyEncryptedUserKey,
        containedKeyId: master.containedKeyId,
      },
      newMasterPasswordHash: master.masterKeyAuthenticationHash,
      masterPasswordHint: master.masterPasswordHint ?? null,
      publicKey:
        rsa?.publicKey ??
        ("accountPublicKey" in accountKeys
          ? accountKeys.accountPublicKey
          : null),
      privateKey:
        rsa?.wrappedPrivateKey ??
        ("userKeyEncryptedAccountPrivateKey" in accountKeys
          ? accountKeys.userKeyEncryptedAccountPrivateKey
          : null),
      v2Keys,
    });
  },
);

export const rotateOfficialAccountKey = factory.createHandlers(
  vValidator("json", OfficialIndependentRotationSchema, redactedValidationHook),
  async (c) => {
    const body = c.req.valid("json");
    const master = body.unlockMethodData.masterPasswordUnlockData;
    const v2Keys = body.wrappedAccountCryptographicState;
    return applyOfficialRotation(c, {
      ...body,
      unlock: {
        ...master.kdf,
        salt: master.salt,
        key: master.masterKeyWrappedUserKey,
        containedKeyId: master.containedKeyId,
      },
      newMasterPasswordHash: null,
      publicKey: v2Keys.publicKeyEncryptionKeyPair.publicKey,
      privateKey: v2Keys.publicKeyEncryptionKeyPair.wrappedPrivateKey,
      v2Keys,
    });
  },
);

type OfficialRotation = Pick<
  OfficialPasswordRotation,
  "accountData" | "oldUserKeyId" | "newUserKeyId" | "snapshotToken"
> & {
  unlockData: Omit<
    OfficialPasswordRotation["accountUnlockData"],
    "masterPasswordUnlockData"
  >;
  unlock: {
    kdfType: number;
    iterations: number;
    memory?: number | null;
    parallelism?: number | null;
    salt?: string | null;
    key: string;
    containedKeyId?: string | null;
  };
  newMasterPasswordHash: string | null;
  masterPasswordHint?: string | null;
  publicKey?: string | null;
  privateKey?: string | null;
  v2Keys?: V2RotationKeys;
};

async function applyOfficialRotation(
  c: Context<HonoEnv>,
  body: OfficialRotation,
) {
  const timestamp = now();
  const current = await readRotationSnapshot(c, timestamp);
  if (
    !current ||
    current.pendingUploads ||
    (body.snapshotToken !== undefined &&
      !constantTimeCredentialEqual(
        body.snapshotToken,
        await snapshotToken(c, current),
      ))
  )
    return errorResponse(
      "The vault changed or still has an attachment upload in progress. Sync the vault and try again.",
      409,
    );
  if (
    body.unlockData.v2UpgradeToken &&
    (!body.v2Keys ||
      hasV2RotationState(current) ||
      body.newMasterPasswordHash !== null)
  )
    return errorResponse(
      "Upgrade tokens require an initial V2 rotation with an unchanged master password.",
      400,
    );
  if (body.unlockData.organizationAccountRecoveryUnlockData.length)
    return errorResponse("Organization account recovery is unsupported.", 400);

  const { user } = current;
  const { unlock, v2Keys } = body;
  if (
    unlock.salt !== (user.master_password_salt ?? user.email) ||
    unlock.kdfType !== user.kdf_type ||
    unlock.iterations !== user.kdf_iterations ||
    (unlock.memory ?? null) !== user.kdf_memory ||
    (unlock.parallelism ?? null) !== user.kdf_parallelism
  )
    return errorResponse(
      "The current password derivation settings must be preserved.",
      400,
    );
  if (
    body.oldUserKeyId &&
    user.user_key_id &&
    body.oldUserKeyId !== user.user_key_id
  )
    return errorResponse(
      "The account encryption key changed. Sync the vault and try again.",
      409,
    );
  if (!body.privateKey || body.publicKey !== user.public_key)
    return errorResponse(
      "Rotation must preserve the account's public key.",
      400,
    );

  if (hasV2RotationState(current)) {
    if (!v2Keys || !user.verifying_key)
      return errorResponse("This account requires a complete V2 key set.", 400);
    if (body.oldUserKeyId !== user.user_key_id)
      return errorResponse(
        "The account encryption key changed. Sync the vault and try again.",
        409,
      );
    if (
      v2Keys.signatureKeyPair.verifyingKey !== user.verifying_key ||
      v2Keys.signatureKeyPair.signatureAlgorithm !== user.signature_algorithm ||
      v2Keys.securityState.securityVersion < (user.security_version ?? 0)
    )
      return errorResponse(
        "Rotation must preserve the verifying key and security version.",
        400,
      );
  }

  const result = normalizeOfficialRotation(body, current, body.privateKey);
  if ("message" in result) return errorResponse(result.message, result.status);
  return commitRotation(c, current, result.rotation, timestamp, true);
}

function normalizeOfficialRotation(
  body: OfficialRotation,
  current: Snapshot,
  privateKey: string,
): { rotation: RotationData } | { message: string; status: 400 | 409 } {
  const { accountData, unlockData, unlock, v2Keys } = body;
  const keyIds = new Set(
    [
      body.newUserKeyId,
      unlock.containedKeyId,
      ...accountData.ciphers.map((cipher) => cipher.encryptedByKeyId),
    ].filter((id) => id != null),
  );
  if (keyIds.size > 1 || (v2Keys && keyIds.size !== 1))
    return {
      message: "Rotation contains conflicting new encryption key IDs.",
      status: 400,
    };

  const currentCiphers = new Map(
    current.ciphers.map((cipher) => [cipher.id, cipher]),
  );
  const currentAttachments = new Map(
    current.attachments.map((attachment) => [attachment.id, attachment]),
  );
  const ciphers: RotationData["ciphers"] = [];
  const attachments: RotationData["attachments"] = [];
  for (const cipher of accountData.ciphers) {
    const previous = currentCiphers.get(cipher.id);
    if (
      !previous ||
      cipher.organizationId ||
      previous.type !== cipher.type ||
      (v2Keys
        ? !cipher.key || !isSealedCipherData(cipher.data)
        : cipher.data != null)
    )
      return {
        message:
          "Rotation must include only the account's personal items in their current format.",
        status: 400,
      };
    if (
      cipher.lastKnownRevisionDate &&
      Math.floor(Date.parse(cipher.lastKnownRevisionDate) / 1000) !==
        previous.updated_at
    )
      return {
        message: "A vault item changed. Sync the vault and try again.",
        status: 409,
      };
    for (const [id, { fileName, key }] of Object.entries(
      cipher.attachments2 ?? {},
    )) {
      if (currentAttachments.get(id)?.cipher_id !== cipher.id)
        return {
          message:
            "Rotation contains an attachment that does not belong to its item.",
          status: 400,
        };
      attachments.push({ id, key, fileName });
    }
    const previousData = JSON.parse(previous.data);
    if (
      isSealedCipherData(previousData.data) &&
      previousData.data !== cipher.data
    )
      return {
        message: "Rotation must preserve the sealed item contents.",
        status: 400,
      };
    const data = buildCipherData(cipher);
    const passwordHistory = cipher.passwordHistory?.length
      ? JSON.stringify(cipher.passwordHistory)
      : null;
    if (
      !v2Keys &&
      (losesEncryptedFields(previousData, JSON.parse(data)) ||
        losesEncryptedFields(
          JSON.parse(previous.fields ?? "null"),
          cipher.fields,
        ) ||
        losesEncryptedFields(
          JSON.parse(previous.password_history ?? "null"),
          cipher.passwordHistory,
        ) ||
        losesEncryptedFields(previous.notes, cipher.notes))
    )
      return {
        message: "Rotation would omit encrypted fields from a vault item.",
        status: 400,
      };
    ciphers.push({
      id: cipher.id,
      key: cipher.key ?? null,
      name: v2Keys ? "" : cipher.name,
      notes: v2Keys ? null : (cipher.notes ?? null),
      data,
      fields:
        !v2Keys && cipher.fields?.length ? JSON.stringify(cipher.fields) : null,
      passwordHistory: v2Keys ? null : passwordHistory,
    });
  }
  return {
    rotation: {
      newUserKeyId: keyIds.values().next().value ?? null,
      newMasterPasswordHash: body.newMasterPasswordHash,
      masterKeyWrappedUserKey: unlock.key,
      encryptedPrivateKey: privateKey,
      masterPasswordHint: body.masterPasswordHint,
      v2Keys,
      upgradeToken: unlockData.v2UpgradeToken,
      ciphers,
      folders: accountData.folders.flatMap(({ id, name }) =>
        id ? [{ id, name }] : [],
      ),
      sends: accountData.sends,
      attachments,
      emergencyAccess: unlockData.emergencyAccessUnlockData.map(
        ({ id, keyEncrypted }) => ({
          id,
          key: keyEncrypted,
        }),
      ),
      passkeys: unlockData.passkeyUnlockData,
      devices: unlockData.deviceKeyUnlockData.map(({ deviceId, ...keys }) => ({
        id: deviceId,
        ...keys,
      })),
    },
  };
}

function losesEncryptedFields(
  previous: unknown,
  replacement: unknown,
): boolean {
  const ciphertext = /^[0-6]\.[^|]+\|/;
  if (typeof previous === "string")
    return (
      ciphertext.test(previous) &&
      (typeof replacement !== "string" || !ciphertext.test(replacement))
    );
  if (previous === null || typeof previous !== "object") return false;
  const next =
    replacement !== null && typeof replacement === "object"
      ? (replacement as Record<string, unknown>)
      : {};
  return Object.entries(previous).some(([key, value]) =>
    losesEncryptedFields(value, next[key]),
  );
}

async function commitRotation(
  c: Context<HonoEnv>,
  current: Snapshot,
  request: RotationData,
  timestamp: number,
  legacyClient = false,
) {
  const actor = c.get("user");
  const db = c.get("db");
  if (
    (request.newUserKeyId !== null &&
      request.newUserKeyId === current.user.user_key_id) ||
    request.masterKeyWrappedUserKey === current.user.key ||
    (request.encryptedPrivateKey === null) !==
      (current.user.private_key === null) ||
    (request.encryptedPrivateKey !== null &&
      request.encryptedPrivateKey === current.user.private_key)
  ) {
    return errorResponse(
      "Provide a new encryption key and rewrapped account key material.",
      400,
    );
  }
  for (const group of [
    "ciphers",
    "folders",
    "sends",
    "attachments",
    "emergencyAccess",
    "devices",
    "passkeys",
  ] as const) {
    if (!sameIds(request[group], current[group]))
      return errorResponse(
        "Rotation must include every record in the account snapshot.",
        400,
      );
  }
  if (!validRotationMaterial(request, current, legacyClient))
    return errorResponse("Invalid rewrapped record key material.", 400);

  const rotationId = crypto.randomUUID();
  const upgradeToken = request.upgradeToken;
  const stamp = upgradeToken ? actor.security_stamp : rotationId;
  const passwordHash =
    request.newMasterPasswordHash === null
      ? undefined
      : await hashPasswordServer(request.newMasterPasswordHash, actor.email);
  const v2 = request.v2Keys;
  const claimed = db
    .selectFrom("users")
    .select("id")
    .where("id", "=", actor.id)
    .where("account_key_rotation_id", "=", rotationId);
  const deviceVersions = JSON.stringify(current.devices);
  const passkeyVersions = JSON.stringify(current.passkeys);
  const emergencyVersions = JSON.stringify(current.emergencyAccess);
  const attachmentVersions = JSON.stringify(current.attachments);
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");
  const claim = db
    .updateTable("users")
    .set({
      key: request.masterKeyWrappedUserKey,
      private_key: request.encryptedPrivateKey,
      user_key_id: request.newUserKeyId,
      master_password_hash: passwordHash,
      ...(v2
        ? {
            signed_public_key: v2.publicKeyEncryptionKeyPair.signedPublicKey,
            security_state: v2.securityState.securityState,
            security_version: v2.securityState.securityVersion,
            signature_algorithm: v2.signatureKeyPair.signatureAlgorithm,
            verifying_key: v2.signatureKeyPair.verifyingKey,
            wrapped_signing_key: v2.signatureKeyPair.wrappedSigningKey,
            v2_upgrade_token: upgradeToken
              ? JSON.stringify(upgradeToken)
              : null,
          }
        : {}),
      master_password_hint:
        request.masterPasswordHint === undefined
          ? current.user.master_password_hint
          : request.masterPasswordHint,
      security_stamp: stamp,
      account_key_rotation_id: rotationId,
      updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
    })
    .where("id", "=", actor.id)
    .where(({ exists }) => exists(session))
    .where(
      sql<boolean>`account_key_rotation_id IS ${current.user.account_key_rotation_id}`,
    )
    .where("updated_at", "=", current.user.updated_at)
    .where(
      sql<boolean>`COALESCE((SELECT revision_date FROM user_revisions WHERE user_id = ${actor.id}), 0) = ${current.revision}`,
    )
    .where(sql<boolean>`NOT EXISTS (
        SELECT 1 FROM attachment_uploads upload JOIN ciphers cipher ON cipher.id = upload.cipher_id
        WHERE cipher.user_id = ${actor.id} AND upload.expires_at > unixepoch()
      )`)
    // Device trust updates can occur independently of the vault revision.
    .where(credentialSetMatches("devices", actor.id, deviceVersions))
    .where(
      credentialSetMatches("webauthn_credentials", actor.id, passkeyVersions),
    )
    // Also guard direct database changes to attachment and emergency-access key material.
    .where(sql<boolean>`NOT EXISTS (
        SELECT 1 FROM json_each(${attachmentVersions}) expected
        LEFT JOIN attachments attachment ON attachment.id = json_extract(expected.value, '$.id')
        WHERE attachment.id IS NULL OR attachment.deleted_at IS NOT NULL
          OR attachment.key IS NOT json_extract(expected.value, '$.key')
          OR attachment.file_name IS NOT json_extract(expected.value, '$.file_name')
      ) AND NOT EXISTS (
        SELECT 1 FROM json_each(${emergencyVersions}) expected
        LEFT JOIN emergency_access access ON access.id = json_extract(expected.value, '$.id')
        LEFT JOIN users grantee ON grantee.id = access.grantee_id
        WHERE access.id IS NULL OR access.key_encrypted IS NOT json_extract(expected.value, '$.key_encrypted')
          OR grantee.public_key IS NOT json_extract(expected.value, '$.public_key')
      )`);

  const revision = sql<number>`MAX(updated_at + 1, ${timestamp})`;
  const [changed] = await c.get("dbDialect").batch([
    claim,
    ...request.ciphers.map(
      ({ id, key, name, notes, data, fields, passwordHistory }) =>
        db
          .updateTable("ciphers")
          .set({
            key,
            name,
            notes,
            data,
            fields,
            password_history: passwordHistory,
            updated_at: revision,
            mutation_token: rotationId,
          })
          .where("id", "=", id)
          .where("user_id", "=", actor.id)
          .where(({ exists }) => exists(claimed)),
    ),
    ...request.folders.map(({ id, name }) =>
      db
        .updateTable("folders")
        .set({ name, updated_at: revision, mutation_token: rotationId })
        .where("id", "=", id)
        .where("user_id", "=", actor.id)
        .where(({ exists }) => exists(claimed)),
    ),
    ...request.sends.map(({ id, key }) =>
      db
        .updateTable("sends")
        .set({ key, updated_at: revision })
        .where("id", "=", id)
        .where("user_id", "=", actor.id)
        .where(({ exists }) => exists(claimed)),
    ),
    ...request.attachments.map(({ id, key, fileName }) =>
      db
        .updateTable("attachments")
        .set({ key, file_name: fileName })
        .where("id", "=", id)
        .where(({ exists }) => exists(claimed)),
    ),
    ...request.emergencyAccess.map(({ id, key }) =>
      db
        .updateTable("emergency_access")
        .set({
          key_encrypted: key,
          updated_at: sql<number>`MAX(updated_at + 1, ${revision})`,
        })
        .where("id", "=", id)
        .where("grantor_id", "=", actor.id)
        .where(({ exists }) => exists(claimed)),
    ),
    ...(["devices", "passkeys"] as const).flatMap((group) =>
      request[group].map((entry) =>
        db
          .updateTable(group === "devices" ? "devices" : "webauthn_credentials")
          .set({
            encrypted_public_key: entry.encryptedPublicKey,
            encrypted_user_key: entry.encryptedUserKey,
            updated_at: revision,
            mutation_token: rotationId,
          })
          .where("id", "=", entry.id)
          .where("user_id", "=", actor.id)
          .where(({ exists }) => exists(claimed)),
      ),
    ),
    db
      .deleteFrom("device_trust_tokens")
      .where("user_id", "=", actor.id)
      .where(({ exists }) => exists(claimed)),
    db
      .deleteFrom("auth_requests")
      .where("user_id", "=", actor.id)
      .where(({ exists }) => exists(claimed)),
    db
      .deleteFrom("attachment_uploads")
      .where(
        "cipher_id",
        "in",
        db
          .selectFrom("ciphers")
          .select("id")
          .where("user_id", "=", actor.id)
          .where("org_id", "is", null),
      )
      .where(({ exists }) => exists(claimed)),
    ...(upgradeToken
      ? []
      : [conditionalRefreshTokenDeletionQuery(db, actor.id, stamp)]),
    conditionalUserRevisionQuery(db, actor.id, stamp, timestamp, rotationId),
    auditEventInsertQuery(
      db,
      {
        actorUserId: actor.id,
        action: "account.encryption-key.rotate",
        category: "auth",
        targetType: "user",
        targetId: actor.id,
        metadata: auditRequestMetadata(c.req.raw),
      },
      sql<boolean>`EXISTS (
          SELECT 1 FROM users WHERE id = ${actor.id} AND account_key_rotation_id = ${rotationId}
        )`,
      timestamp,
    ),
  ]);
  if (changed.numAffectedRows !== 1n)
    return errorResponse(
      "The vault changed during rotation. Reload the rotation data.",
      409,
    );
  if (upgradeToken)
    notifyAccountKeyUpgrade(c, Math.max(current.revision + 1, timestamp));
  else notifyAccountLogout(c);
  return legacyClient ? c.body(null, 200) : c.body(null, 204);
}

function credentialSetMatches(
  table: "devices" | "webauthn_credentials",
  userId: string,
  expected: string,
) {
  const name = sql.table(table);
  const purpose =
    table === "webauthn_credentials"
      ? sql`AND purpose = 'login' AND supports_prf = 1`
      : sql``;
  return sql<boolean>`(
    SELECT COUNT(*) FROM ${name}
    WHERE user_id = ${userId}
      AND encrypted_user_key != '' AND encrypted_public_key != '' AND encrypted_private_key != ''
      ${purpose}
  ) = json_array_length(${expected}) AND NOT EXISTS (
    SELECT 1 FROM json_each(${expected}) item
    LEFT JOIN ${name} saved ON saved.id = json_extract(item.value, '$.id') AND saved.user_id = ${userId}
      AND saved.encrypted_private_key != '' ${purpose}
    WHERE saved.id IS NULL
      OR saved.encrypted_public_key IS NOT json_extract(item.value, '$.encrypted_public_key')
      OR saved.encrypted_user_key IS NOT json_extract(item.value, '$.encrypted_user_key')
  )`;
}
