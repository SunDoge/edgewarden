import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { sql } from "kysely";
import type { HonoEnv } from "../env";
import { factory } from "../http/factory";
import { redactedValidationHook } from "../middleware/validation";
import {
  AccountKeyInitializationSchema,
  AccountActionVerificationSchema,
  ChangeKdfSchema,
  ChangePasswordSchema,
  SetUserKeyIdSchema,
  SetVerifyDevicesSchema,
  UpdateAvatarSchema,
  UpdateProfileSchema,
  VerifyPasswordSchema,
} from "../schemas/accounts";
import { isPasswordWrappedV2Key } from "../schemas/registration";
import { rotateUserApiKey } from "../services/account-api-key";
import { verifyAccountActionSecret } from "../services/account-action-verification";
import {
  notifyAccountLogout,
  notifyRevokedAccountSessions,
} from "../services/account-logout";
import { newDeviceVerificationEnabled } from "../services/login-email-codes";
import {
  hashPasswordServer,
  invalidateUserCache,
  sessionIdentityQuery,
  verifyPassword,
} from "../services/auth";
import {
  decryptCredential,
  encryptCredential,
  hashCredential,
} from "../services/credential-protection";
import {
  conditionalRefreshTokenDeletionQuery,
  conditionalUserRevisionQuery,
  conditionalUserUpdatedAtRevisionQuery,
} from "../services/db/batch";
import * as revisionsDb from "../services/db/revisions";
import * as usersDb from "../services/db/users";
import * as webauthnDb from "../services/db/webauthn";
import { profileOrganizationToResponse } from "../services/organizations/profile-presentation";
import { errorResponse } from "../utils/response";
import { now, toIso } from "../utils/time";
import { buildAccountKeys } from "../utils/user-decryption";
import { userYubicoPublicIds } from "../utils/yubico";

function buildProfileResponse(
  user: NonNullable<Awaited<ReturnType<typeof usersDb.getUserById>>>,
  twoFactorPasskeys = 0,
  organizations: Array<Record<string, unknown>> = [],
  newDeviceEmailAvailable = false,
) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    emailVerified: user.email_verified === 1,
    masterPasswordSalt: user.master_password_salt ?? user.email,
    premium: true,
    premiumFromOrganization: false,
    masterPasswordHint: user.master_password_hint,
    culture: "en-US",
    twoFactorEnabled:
      !!user.totp_secret ||
      !!user.two_factor_email ||
      twoFactorPasskeys > 0 ||
      userYubicoPublicIds(user as any).length > 0,
    key: user.key,
    privateKey: user.private_key,
    publicKey: user.public_key,
    accountKeys: buildAccountKeys(user),
    securityStamp: user.security_stamp,
    forcePasswordReset: false,
    usesKeyConnector: false,
    avatarColor: user.avatar_color,
    kdf: user.kdf_type,
    kdfIterations: user.kdf_iterations,
    kdfMemory: user.kdf_memory ?? null,
    kdfParallelism: user.kdf_parallelism ?? null,
    creationDate: toIso(user.created_at),
    verifyDevices: user.verify_devices === 1,
    newDeviceEmailAvailable,
    twoFactorEmailEnabled: Boolean(user.two_factor_email),
    organizations,
    organizationsNew: organizations,
    providers: [],
    providerOrganizations: [],
    object: "profile",
  };
}

async function getProfileOrganizations(
  db: Parameters<typeof usersDb.getUserById>[0],
  userId: string,
): Promise<Array<Record<string, unknown>>> {
  const rows = await db
    .selectFrom("org_members as member")
    .innerJoin("organizations as org", "org.id", "member.org_id")
    .select([
      "member.id as member_id",
      "member.org_id",
      "member.key",
      "member.role",
      "member.status",
      "member.access_all",
      "org.name",
      "org.public_key",
      "org.private_key",
      "org.created_at",
      "org.updated_at",
    ])
    .where("member.user_id", "=", userId)
    .where("member.status", "=", "confirmed")
    .where("org.deletion_requested_at", "is", null)
    .execute();
  return rows.map((row) => profileOrganizationToResponse(row, userId));
}

export const listAccountOrganizations = factory.createHandlers(async (c) =>
  c.json({
    data: await getProfileOrganizations(c.get("db"), c.get("user").id),
    object: "list",
    continuationToken: null,
  }),
);

function buildKeysResponse(
  user: Parameters<typeof buildAccountKeys>[0] & { key: string },
) {
  return {
    key: user.key,
    publicKey: user.public_key,
    privateKey: user.private_key,
    accountKeys: buildAccountKeys(user),
    object: "keys",
  };
}

// Current clients read accountKeys; the top-level fields remain for older clients.
export const getKeys = factory.createHandlers(async (c) => {
  return c.json(buildKeysResponse(c.get("user")));
});

async function loadProfileResponse(
  c: Context<HonoEnv>,
  user: Parameters<typeof buildProfileResponse>[0],
) {
  const db = c.get("db");
  const [count, organizations, newDeviceEmailAvailable] = await Promise.all([
    webauthnDb.countAccountPasskeyCredentialsByUserId(db, user.id, "twoFactor"),
    getProfileOrganizations(db, user.id),
    newDeviceVerificationEnabled(db, c.env),
  ]);
  return buildProfileResponse(
    user,
    count,
    organizations,
    newDeviceEmailAvailable,
  );
}

// GET /api/accounts/profile
export const getProfile = factory.createHandlers(async (c) =>
  c.json(await loadProfileResponse(c, c.get("user"))),
);

// PUT /api/accounts/profile
export const updateProfile = factory.createHandlers(
  vValidator("json", UpdateProfileSchema),
  async (c) => {
    const body = c.req.valid("json");
    const user = c.get("user");
    const db = c.get("db");
    const updatedAt = Math.max(now(), user.updated_at + 1);

    let query = db
      .updateTable("users")
      .set({
        name: body.name ?? user.name,
        master_password_hint:
          body.masterPasswordHint ?? user.master_password_hint,
        updated_at: updatedAt,
      })
      .where("id", "=", user.id)
      .where("name", "=", user.name)
      .where("updated_at", "=", user.updated_at);
    query = user.master_password_hint
      ? query.where("master_password_hint", "=", user.master_password_hint)
      : query.where("master_password_hint", "is", null);
    const [changed] = await c
      .get("dbDialect")
      .batch([
        query,
        conditionalUserUpdatedAtRevisionQuery(
          db,
          user.id,
          updatedAt,
          updatedAt,
        ),
      ]);
    if (changed.numAffectedRows !== 1n)
      return errorResponse("Profile was changed by another request.", 409);
    invalidateUserCache(user.id);

    const updated = await usersDb.getUserById(db, user.id);
    if (!updated) return errorResponse("Profile not found", 404);
    return c.json(await loadProfileResponse(c, updated));
  },
);

export const updateAvatar = factory.createHandlers(
  vValidator("json", UpdateAvatarSchema),
  async (c) => {
    const { avatarColor } = c.req.valid("json");
    const user = c.get("user");
    const db = c.get("db");
    const timestamp = now();
    const [changed] = await c.get("dbDialect").batch([
      db
        .updateTable("users")
        .set({
          avatar_color: avatarColor,
          updated_at: sql<number>`MAX(updated_at + 1, ${timestamp})`,
        })
        .where("id", "=", user.id)
        .where("security_stamp", "=", user.security_stamp)
        .where("status", "=", "active")
        .where("deletion_requested_at", "is", null)
        .returningAll(),
      conditionalUserRevisionQuery(db, user.id, user.security_stamp, timestamp),
    ]);
    const updated = changed.rows[0];
    if (!updated)
      return c.json(
        { message: "Profile was changed by another request.", Object: "error" },
        409,
      );
    invalidateUserCache(user.id);
    return c.json(await loadProfileResponse(c, updated));
  },
);

// Backfill only: changing an existing id belongs to a full user-key rotation.
export const setUserKeyId = factory.createHandlers(
  vValidator("json", SetUserKeyIdSchema),
  async (c) => {
    const user = c.get("user");
    const { userKeyId } = c.req.valid("json");
    // Test NULL in the write itself; cached users and concurrent devices must
    // never overwrite a previously recorded key id.
    const changed = await c
      .get("db")
      .updateTable("users")
      .set({ user_key_id: userKeyId })
      .where("id", "=", user.id)
      .where("user_key_id", "is", null)
      .executeTakeFirst();
    if (changed.numUpdatedRows !== 1n)
      return errorResponse("User key id is already set.", 400);
    invalidateUserCache(user.id);
    return c.body(null, 204);
  },
);

// POST /api/accounts/keys
export const setKeys = factory.createHandlers(
  vValidator("json", AccountKeyInitializationSchema, redactedValidationHook),
  async (c) => {
    const body = c.req.valid("json");
    const user = c.get("user");
    const db = c.get("db");
    const v2 = body.accountKeys;
    const publicKey =
      v2?.publicKeyEncryptionKeyPair.publicKey ?? body.publicKey;
    const privateKey =
      v2?.publicKeyEncryptionKeyPair.wrappedPrivateKey ??
      body.encryptedPrivateKey;
    if (!publicKey || !privateKey)
      return errorResponse("Supply a complete account key pair.", 400);
    if (v2 && !isPasswordWrappedV2Key(user.key))
      return errorResponse(
        "V2 initialization requires a password-wrapped user key.",
        400,
      );

    const state = {
      public_key: publicKey,
      private_key: privateKey,
      signed_public_key: v2?.publicKeyEncryptionKeyPair.signedPublicKey ?? null,
      security_state: v2?.securityState.securityState ?? null,
      security_version: v2?.securityState.securityVersion ?? null,
      signature_algorithm: v2?.signatureKeyPair.signatureAlgorithm ?? null,
      wrapped_signing_key: v2?.signatureKeyPair.wrappedSigningKey ?? null,
      verifying_key: v2?.signatureKeyPair.verifyingKey ?? null,
      ...(v2 && body.userKeyId ? { user_key_id: body.userKeyId } : {}),
    };
    const timestamp = Math.max(now(), user.updated_at + 1);
    const initializationId = crypto.randomUUID();
    const initialize = db
      .updateTable("users")
      .set({
        ...state,
        // Fence writes that began before the account acquired its key format.
        account_key_rotation_id: initializationId,
        updated_at: timestamp,
      })
      .where("id", "=", user.id)
      .where("security_stamp", "=", user.security_stamp)
      .where("status", "=", "active")
      .where("deletion_requested_at", "is", null)
      .where(
        sql<boolean>`NULLIF(TRIM(public_key), '') IS NULL AND NULLIF(TRIM(private_key), '') IS NULL`,
      )
      .where("signature_algorithm", "is", null)
      .where("signed_public_key", "is", null)
      .where("security_state", "is", null)
      .where("security_version", "is", null)
      .where("verifying_key", "is", null)
      .where("wrapped_signing_key", "is", null)
      .$if(Boolean(v2 && body.userKeyId), (query) =>
        query.where(
          sql<boolean>`(user_key_id IS NULL OR user_key_id = ${body.userKeyId ?? null})`,
        ),
      )
      // Initialization is not a V1-to-V2 conversion. Existing ciphertext or
      // key grants must go through a key rotation that rewraps those records.
      .$if(Boolean(v2), (query) =>
        query.where(sql<boolean>`
          NOT EXISTS (SELECT 1 FROM ciphers WHERE user_id = ${user.id})
          AND NOT EXISTS (SELECT 1 FROM folders WHERE user_id = ${user.id})
          AND NOT EXISTS (SELECT 1 FROM sends WHERE user_id = ${user.id})
          AND NOT EXISTS (
            SELECT 1 FROM org_members WHERE user_id = ${user.id} AND key IS NOT NULL
          )
          AND NOT EXISTS (
            SELECT 1 FROM emergency_access WHERE key_encrypted IS NOT NULL
              AND (grantor_id = ${user.id} OR grantee_id = ${user.id})
          )
          AND NOT EXISTS (
            SELECT 1 FROM devices WHERE user_id = ${user.id} AND encrypted_user_key IS NOT NULL
          )
          AND NOT EXISTS (
            SELECT 1 FROM webauthn_credentials WHERE user_id = ${user.id} AND encrypted_user_key IS NOT NULL
          )
        `),
      )
      .returningAll();
    const [changed] = await c
      .get("dbDialect")
      .batch([
        initialize,
        conditionalUserRevisionQuery(
          db,
          user.id,
          user.security_stamp,
          timestamp,
          initializationId,
        ),
      ]);
    const initialized = changed.rows[0];
    if (initialized) {
      invalidateUserCache(user.id);
      return c.json(buildKeysResponse(initialized));
    }

    // Accept a retry of the same request without touching its revision.
    const current = await usersDb.getUserById(db, user.id);
    if (
      current?.security_stamp === user.security_stamp &&
      Object.keys(state).every((field) => {
        const key = field as keyof typeof state;
        return state[key] === current[key];
      })
    )
      return c.json(buildKeysResponse(current));
    return errorResponse(
      "Account keys already exist or must be changed through key rotation.",
      409,
    );
  },
);

async function rewrapMasterPasswordKey(
  c: Context<HonoEnv>,
  data: {
    currentHash: string;
    newHash: string;
    key: string;
    hint?: string | null;
    kdf?: {
      kdfType: number;
      iterations: number;
      memory?: number | null;
      parallelism?: number | null;
    };
  },
): Promise<Response> {
  const user = c.get("user");
  const db = c.get("db");

  const valid = await verifyPassword(
    data.currentHash,
    user.master_password_hash,
    user.email,
  );
  if (!valid) return errorResponse("Current password is incorrect.", 400);

  const newHash = await hashPasswordServer(data.newHash, user.email);
  const newStamp = crypto.randomUUID();
  const session = sessionIdentityQuery(db, c.get("payload")).select("id");

  const ts = now();
  const [updated] = await c.get("dbDialect").batch([
    db
      .updateTable("users")
      .set({
        master_password_hash: newHash,
        master_password_hint: data.hint ?? user.master_password_hint,
        key: data.key,
        ...(data.kdf && {
          kdf_type: data.kdf.kdfType,
          kdf_iterations: data.kdf.iterations,
          kdf_memory: data.kdf.memory ?? null,
          kdf_parallelism: data.kdf.parallelism ?? null,
        }),
        // A password or KDF change rewraps the same user key.
        security_stamp: newStamp,
        updated_at: ts,
      })
      .where("id", "=", user.id)
      .where(({ exists }) => exists(session))
      .where("account_key_rotation_id", "is", user.account_key_rotation_id)
      .where("user_key_id", "is", user.user_key_id)
      .where("master_password_hash", "=", user.master_password_hash),
    conditionalRefreshTokenDeletionQuery(db, user.id, newStamp),
    conditionalUserRevisionQuery(db, user.id, newStamp, ts),
  ]);
  if (updated.numAffectedRows !== 1n)
    return errorResponse("Account credentials or device session changed.", 409);

  if (data.kdf) notifyRevokedAccountSessions(c, user.id, user.security_stamp);
  else notifyAccountLogout(c);
  return new Response(null, { status: 200 });
}

export const changePassword = factory.createHandlers(
  vValidator("json", ChangePasswordSchema, redactedValidationHook),
  (c) => {
    const body = c.req.valid("json");
    const user = c.get("user");
    if (body.authenticationData && body.unlockData) {
      const salt = user.master_password_salt ?? user.email;
      if (
        [body.authenticationData, body.unlockData].some(
          ({ kdf, salt: inputSalt }) =>
            inputSalt !== salt ||
            kdf.kdfType !== user.kdf_type ||
            kdf.iterations !== user.kdf_iterations ||
            (kdf.memory ?? null) !== user.kdf_memory ||
            (kdf.parallelism ?? null) !== user.kdf_parallelism,
        )
      )
        return errorResponse(
          "Master password salt and KDF must remain unchanged.",
          400,
        );
      if (
        user.user_key_id &&
        body.unlockData.containedKeyId &&
        body.unlockData.containedKeyId !== user.user_key_id
      )
        return errorResponse("Invalid user key id.", 400);
      return rewrapMasterPasswordKey(c, {
        currentHash: body.masterPasswordHash,
        newHash: body.authenticationData.masterPasswordAuthenticationHash,
        key: body.unlockData.masterKeyWrappedUserKey,
        hint: body.masterPasswordHint,
      });
    }
    if (!body.newMasterPasswordHash || !body.key)
      return errorResponse("Master password change data required.", 400);
    return rewrapMasterPasswordKey(c, {
      currentHash: body.masterPasswordHash,
      newHash: body.newMasterPasswordHash,
      key: body.key,
      hint: body.masterPasswordHint,
    });
  },
);

export const changeKdf = factory.createHandlers(
  vValidator("json", ChangeKdfSchema, redactedValidationHook),
  (c) => {
    const { authenticationData, unlockData, masterPasswordHash } =
      c.req.valid("json");
    const user = c.get("user");
    const salt = user.master_password_salt ?? user.email.toLowerCase();
    const kdf = unlockData.kdf;
    const authKdf = authenticationData.kdf;
    if (authenticationData.salt !== salt || unlockData.salt !== salt)
      return errorResponse("Invalid master password salt.", 400);
    if (
      authKdf.kdfType !== kdf.kdfType ||
      authKdf.iterations !== kdf.iterations ||
      (authKdf.memory ?? null) !== (kdf.memory ?? null) ||
      (authKdf.parallelism ?? null) !== (kdf.parallelism ?? null)
    )
      return errorResponse(
        "Authentication and unlock KDF settings must match.",
        400,
      );
    if (
      user.user_key_id &&
      unlockData.containedKeyId &&
      unlockData.containedKeyId !== user.user_key_id
    )
      return errorResponse("Invalid user key id.", 400);

    return rewrapMasterPasswordKey(c, {
      currentHash: masterPasswordHash,
      newHash: authenticationData.masterPasswordAuthenticationHash,
      key: unlockData.masterKeyWrappedUserKey,
      kdf,
    });
  },
);

// POST /api/accounts/verify-password
export const verifyAccountPassword = factory.createHandlers(
  vValidator("json", VerifyPasswordSchema),
  async (c) => {
    const { masterPasswordHash } = c.req.valid("json");
    const user = c.get("user");

    const valid = await verifyPassword(
      masterPasswordHash,
      user.master_password_hash,
      user.email,
    );
    if (!valid) return errorResponse("Invalid password.", 400);
    return new Response(null, { status: 200 });
  },
);

export const setVerifyDevices = factory.createHandlers(
  vValidator("json", SetVerifyDevicesSchema),
  async (c) => {
    const body = c.req.valid("json");
    const user = c.get("user");
    if (
      !(await verifyPassword(
        body.secret,
        user.master_password_hash,
        user.email,
      ))
    )
      return errorResponse("User verification failed.", 400);

    const updatedAt = Math.max(now(), user.updated_at + 1);
    const changed = await c
      .get("db")
      .updateTable("users")
      .set({
        verify_devices: body.verifyDevices ? 1 : 0,
        updated_at: updatedAt,
      })
      .where("id", "=", user.id)
      .where("updated_at", "=", user.updated_at)
      .executeTakeFirst();
    if (changed.numUpdatedRows !== 1n)
      return errorResponse("Account was changed by another request.", 409);
    invalidateUserCache(user.id);
    return new Response(null, { status: 200 });
  },
);

// GET /api/accounts/revision-date
export const getRevisionDate = factory.createHandlers(async (c) => {
  const user = c.get("user");
  const db = c.get("db");
  const revisionDate = await revisionsDb.getRevisionDate(db, user.id);
  return c.json(revisionDate);
});

// API keys are account credentials and require fresh account verification.
export const getApiKey = factory.createHandlers(
  vValidator("json", AccountActionVerificationSchema, redactedValidationHook),
  async (c) => {
    const user = c.get("user");
    if (!(await verifyAccountActionSecret(c, c.req.valid("json"))))
      return errorResponse("User verification failed.", 400);

    const db = c.get("db");
    const currentKey = db
      .selectFrom("users")
      .select("api_key_encrypted")
      .where("id", "=", user.id)
      .where("security_stamp", "=", user.security_stamp)
      .where("status", "=", "active")
      .where("deletion_requested_at", "is", null);
    const account = await currentKey.executeTakeFirst();
    if (!account) return errorResponse("Account security changed.", 409);
    let key: string;
    if (account.api_key_encrypted) {
      try {
        key = await decryptCredential(
          account.api_key_encrypted,
          c.env.DATA_ENCRYPTION_SECRET,
          "api-key",
        );
      } catch {
        return errorResponse("Stored API key cannot be decrypted", 500);
      }
    } else {
      const candidate = crypto.randomUUID().replace(/-/g, "");
      const [hash, encrypted] = await Promise.all([
        hashCredential(candidate),
        encryptCredential(candidate, c.env.DATA_ENCRYPTION_SECRET, "api-key"),
      ]);
      const created = await db
        .updateTable("users")
        .set({
          api_key_hash: hash,
          api_key_encrypted: encrypted,
          updated_at: now(),
        })
        .where("id", "=", user.id)
        .where("security_stamp", "=", user.security_stamp)
        .where("status", "=", "active")
        .where("deletion_requested_at", "is", null)
        .where("api_key_encrypted", "is", null)
        .executeTakeFirst();
      if (created.numUpdatedRows === 1n) {
        key = candidate;
        invalidateUserCache(user.id);
      } else {
        const winner = await currentKey.executeTakeFirst();
        if (!winner?.api_key_encrypted)
          return errorResponse("API key creation conflicted", 409);
        try {
          key = await decryptCredential(
            winner.api_key_encrypted,
            c.env.DATA_ENCRYPTION_SECRET,
            "api-key",
          );
        } catch {
          return errorResponse("Stored API key cannot be decrypted", 500);
        }
      }
    }
    return c.json({ apiKey: key, object: "apiKey" });
  },
);

export const rotateApiKey = factory.createHandlers(
  vValidator("json", AccountActionVerificationSchema, redactedValidationHook),
  async (c) => {
    const user = c.get("user");
    if (!(await verifyAccountActionSecret(c, c.req.valid("json"))))
      return errorResponse("User verification failed.", 400);

    const key = await rotateUserApiKey(
      c.get("db"),
      user.id,
      user.api_key_encrypted,
      c.env.DATA_ENCRYPTION_SECRET,
      user.security_stamp,
    );
    if (!key)
      return errorResponse("API key was rotated by another request.", 409);
    invalidateUserCache(user.id);
    return c.json({ apiKey: key, object: "apiKey" });
  },
);
