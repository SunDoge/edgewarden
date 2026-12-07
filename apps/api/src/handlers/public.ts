import { EDGEWARDEN_VERSION } from "@edgewarden/shared";
import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { sql } from "kysely";
import * as v from "valibot";
import { LIMITS } from "../config";
import { isDemoRuntime } from "../demo/policy";
import type { HonoEnv } from "../env";
import { factory } from "../http/factory";
import {
  checkAccountRateLimit,
  checkIpRateLimit,
} from "../middleware/rate-limit";
import type { V2RotationKeys } from "../schemas/account-key-rotation";
import {
  type WebRegistrationInput,
  WebRegistrationSchema,
} from "../schemas/registration";
import { hashPasswordServer } from "../services/auth";
import { getBlobStorageKind } from "../services/blob-store";
import { hashCredential } from "../services/credential-protection";
import { executeBatch, revisionQuery } from "../services/db/batch";
import type { EdgewardenBatchQuery } from "../services/db/d1-dialect";
import * as usersDb from "../services/db/users";
import { escapeEmailHtml, scheduleTransactionalEmail } from "../services/email";
import {
  adminPasswordConfigured,
  BOOTSTRAP_LOCK_KEY,
  inviteConsumptionLockKey,
  type loadRegistrationPolicy,
  loadRegistrationState,
  verifyBootstrapSecret,
} from "../services/registration-policy";
import { sendEmailVerificationEnabled } from "../services/sends/recipient-codes";
import {
  turnstileEnabled,
  turnstileSiteKey,
  verifyTurnstileToken,
} from "../services/turnstile";
import { loadV2AutoUpgradePolicy } from "../services/v2-upgrade-policy";
import { getSafeJwtSecret } from "../utils/direct-upload";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

export const registerAccount = factory.createHandlers(
  vValidator("json", WebRegistrationSchema),
  (c) => createRegisteredAccount(c, c.req.valid("json")),
);

export async function createRegisteredAccount(
  c: Context<HonoEnv>,
  body: WebRegistrationInput,
  official?: {
    salt: string;
    keyId?: string | null;
    keys?: V2RotationKeys;
    invite?: { kind: "organization" | "emergency"; id: string };
  },
) {
  if (!official && !(await checkIpRateLimit(c, "register"))) {
    return errorResponse("Too many registration attempts", 429);
  }
  if (
    turnstileEnabled(c.env) &&
    !(await verifyTurnstileToken(
      c.env,
      body.captchaResponse ?? "",
      "register",
      c.req.header("CF-Connecting-IP"),
    ))
  ) {
    return errorResponse("Captcha verification failed", 400);
  }
  const db = c.get("db");
  const email = body.email.toLowerCase();
  const { policy, userCount, bootstrapLock } = await loadRegistrationState(
    db,
    c.env,
  );
  const demo = isDemoRuntime(c.env);
  const isBootstrap = !demo && userCount === 0 && !bootstrapLock;
  if (official && (isBootstrap || demo))
    return errorResponse(
      "Complete initial registration in the Edgewarden web vault.",
      403,
    );
  if (!demo && userCount === 0 && bootstrapLock)
    return errorResponse("Bootstrap has already been completed", 403);

  const inviteCode = body.inviteCode?.trim();
  const inviteCodeHash = inviteCode ? await hashCredential(inviteCode) : null;
  const invite =
    !official && inviteCodeHash && policy.invitationsAllowed
      ? await db
          .selectFrom("invites")
          .selectAll()
          .where("code", "=", inviteCodeHash)
          .where("status", "=", "active")
          .where("expires_at", ">", now())
          .executeTakeFirst()
      : null;
  const organizationInvite =
    !invite &&
    inviteCodeHash &&
    policy.invitationsAllowed &&
    (!official || official.invite?.kind === "organization")
      ? await db
          .selectFrom("organization_invitations as invitation")
          .innerJoin(
            "org_members as member",
            "member.id",
            "invitation.member_id",
          )
          .innerJoin("organizations as org", "org.id", "member.org_id")
          .select(["invitation.code", "member.email", "member.id"])
          .where("invitation.code", "=", inviteCodeHash)
          .where("invitation.expires_at", ">", now())
          .where("member.status", "=", "invited")
          .where("org.deletion_requested_at", "is", null)
          .executeTakeFirst()
      : null;
  const emergencyInvite =
    !invite &&
    !organizationInvite &&
    inviteCodeHash &&
    (!official || official.invite?.kind === "emergency") &&
    (policy.invitationsAllowed || policy.signupsAllowed)
      ? await db
          .selectFrom("emergency_access_invitations as invitation")
          .innerJoin("users as grantor", "grantor.id", "invitation.grantor_id")
          .select(["invitation.code", "invitation.email", "invitation.id"])
          .where("invitation.code", "=", inviteCodeHash)
          .where("invitation.expires_at", ">", now())
          .where("invitation.recipient_id", "is", null)
          .where("grantor.status", "=", "active")
          .where("grantor.deletion_requested_at", "is", null)
          .executeTakeFirst()
      : null;
  const registrationInvite = invite ?? organizationInvite ?? emergencyInvite;
  if (
    official?.invite &&
    (organizationInvite ?? emergencyInvite)?.id !== official.invite.id
  )
    return errorResponse("Invite is invalid or expired", 400);
  if (inviteCode && !registrationInvite)
    return errorResponse("Invite is invalid or expired", 400);
  if (
    registrationInvite &&
    registrationInvite.email?.trim().toLowerCase() !== email
  ) {
    return errorResponse("Invite does not match this email address", 400);
  }
  if (isBootstrap) {
    if (!(await verifyBootstrapSecret(c.env, body.adminPassword))) {
      return errorResponse(
        "Admin password is required to create the first account",
        403,
      );
    }
  } else if (!policy.signupsAllowed && !registrationInvite) {
    return errorResponse("Registration is disabled", 403);
  }
  if (await usersDb.getUserByEmail(db, email)) {
    return errorResponse("Email already taken.", 400);
  }
  if (body.kdf === 0 && body.kdfIterations < 100_000) {
    return errorResponse("PBKDF2 iterations must be at least 100000", 400);
  }
  if (body.kdf === 1 && body.kdfIterations < 2) {
    return errorResponse("Argon2id iterations must be at least 2", 400);
  }
  if (
    body.kdf === 1 &&
    (!Number.isInteger(body.kdfMemory) ||
      (body.kdfMemory ?? 0) < 8 ||
      !Number.isInteger(body.kdfParallelism) ||
      (body.kdfParallelism ?? 0) < 1)
  ) {
    return errorResponse(
      "Argon2id memory must be at least 8 MiB and parallelism at least 1",
      400,
    );
  }

  const passwordHash = await hashPasswordServer(body.masterPasswordHash, email);
  const role = isBootstrap ? "admin" : "user";
  const userId = crypto.randomUUID();
  const ts = now();
  const cryptoState = body.v2?.accountKeys ?? official?.keys;
  const userValues = {
    id: userId,
    email,
    name: body.name ?? null,
    master_password_hash: passwordHash,
    master_password_hint: body.masterPasswordHint ?? null,
    key: body.key,
    private_key: body.keys?.encryptedPrivateKey ?? null,
    public_key: body.keys?.publicKey ?? null,
    master_password_salt: official?.salt ?? email,
    ...(cryptoState && {
      user_key_id: body.v2?.userKeyId ?? official?.keyId ?? null,
      private_key: cryptoState.publicKeyEncryptionKeyPair.wrappedPrivateKey,
      public_key: cryptoState.publicKeyEncryptionKeyPair.publicKey,
      signed_public_key: cryptoState.publicKeyEncryptionKeyPair.signedPublicKey,
      security_state: cryptoState.securityState.securityState,
      security_version: cryptoState.securityState.securityVersion,
      signature_algorithm: cryptoState.signatureKeyPair.signatureAlgorithm,
      wrapped_signing_key: cryptoState.signatureKeyPair.wrappedSigningKey,
      verifying_key: cryptoState.signatureKeyPair.verifyingKey,
    }),
    kdf_type: body.kdf,
    kdf_iterations: body.kdfIterations,
    kdf_memory: body.kdfMemory ?? null,
    kdf_parallelism: body.kdfParallelism ?? null,
    security_stamp: crypto.randomUUID(),
    role,
    created_at: ts,
    updated_at: ts,
  };
  const userInsert = registrationInvite
    ? db
        .insertInto("users")
        .columns(Object.keys(userValues) as Array<keyof typeof userValues>)
        .expression(
          db
            .selectFrom("config")
            .select(
              Object.entries(userValues).map(([column, value]) =>
                sql`${value}`.as(column),
              ),
            )
            .where(
              "key",
              "=",
              inviteConsumptionLockKey(registrationInvite.code),
            )
            .where("value", "=", userId),
        )
    : db.insertInto("users").values(userValues);
  const statements: EdgewardenBatchQuery[] = [
    userInsert,
    revisionQuery(db, userId, ts),
  ];
  if (isBootstrap)
    statements.unshift(
      db
        .insertInto("config")
        .values({ key: BOOTSTRAP_LOCK_KEY, value: userId }),
    );
  if (invite) {
    statements.unshift(
      sql`
					INSERT INTO config (key, value)
					SELECT ${inviteConsumptionLockKey(invite.code)}, ${userId}
					FROM invites
					WHERE code = ${invite.code}
					  AND status = 'active'
					  AND expires_at > ${ts}
					  AND lower(trim(email)) = ${email}
				`.compile(db),
    );
    statements.push(
      db
        .updateTable("invites")
        .set({ status: "used", used_by: userId, updated_at: ts })
        .where("code", "=", invite.code)
        .where("status", "=", "active")
        .where("expires_at", ">", ts)
        .where(sql<boolean>`lower(trim(email)) = ${email}`),
    );
  }
  if (organizationInvite) {
    statements.unshift(
      sql`
        INSERT INTO config (key, value)
        SELECT ${inviteConsumptionLockKey(organizationInvite.code)}, ${userId}
        FROM organization_invitations invitation
        INNER JOIN org_members member ON member.id = invitation.member_id
        INNER JOIN organizations org ON org.id = member.org_id
        WHERE invitation.code = ${organizationInvite.code}
          AND invitation.expires_at > ${ts}
          AND member.status = 'invited'
          AND org.deletion_requested_at IS NULL
          AND member.email = ${email}
      `.compile(db),
    );
  }
  if (emergencyInvite) {
    statements.unshift(
      sql`
        INSERT INTO config (key, value)
        SELECT ${inviteConsumptionLockKey(emergencyInvite.code)}, ${userId}
        FROM emergency_access_invitations invitation
        INNER JOIN users grantor ON grantor.id = invitation.grantor_id
        WHERE invitation.code = ${emergencyInvite.code} AND invitation.email = ${email}
          AND invitation.expires_at > ${ts} AND invitation.recipient_id IS NULL
          AND grantor.status = 'active' AND grantor.deletion_requested_at IS NULL
      `.compile(db),
    );
    statements.push(
      db
        .updateTable("emergency_access_invitations")
        .set({ recipient_id: userId })
        .where("code", "=", emergencyInvite.code)
        .where("recipient_id", "is", null)
        .where((eb) =>
          eb.exists(
            db.selectFrom("users").select("id").where("id", "=", userId),
          ),
        ),
    );
  }
  try {
    await executeBatch(c.get("dbDialect"), statements);
  } catch (error) {
    if (await usersDb.getUserByEmail(db, email))
      return errorResponse("Email already taken.", 400);
    if (isBootstrap || registrationInvite)
      return errorResponse("Registration was already completed", 409);
    throw error;
  }
  return new Response(null, { status: 204 });
}

export const publicPasswordHint = factory.createHandlers(
  vValidator(
    "json",
    v.object({ email: v.pipe(v.string(), v.trim(), v.email()) }),
  ),
  async (c) => {
    const email = c.req.valid("json").email.toLowerCase();
    const scope = "password-hint";
    if (
      !isDemoRuntime(c.env) &&
      (await checkIpRateLimit(c, scope)) &&
      (await checkAccountRateLimit(c, email, scope))
    ) {
      scheduleTransactionalEmail(
        c.executionCtx,
        c.env,
        async (_settings, db) => {
          const user = await usersDb.getUserByEmail(db, email);
          const hint = user?.master_password_hint?.trim();
          if (user?.status !== "active" || !hint) return null;
          return {
            to: user.email,
            subject: "Your Edgewarden master password hint",
            text: `Someone requested your password hint.\n\n${hint}\n\nIf you did not request this, you can ignore this email.`,
            html: `<p>Someone requested your password hint.</p><p>${escapeEmailHtml(hint)}</p><p>If you did not request this, you can ignore this email.</p>`,
            tag: "password-hint",
          };
        },
      );
    }
    return c.body(null, 204);
  },
);

function configPayload(
  origin: string,
  env: CloudflareBindings,
  bootstrapRequired: boolean,
  registration: Awaited<ReturnType<typeof loadRegistrationPolicy>>,
  sendEmailVerification: boolean,
  autoUpgradeV2: boolean,
) {
  return {
    version: LIMITS.compatibility.bitwardenServerVersion,
    edgewardenVersion: EDGEWARDEN_VERSION,
    gitHash: null,
    server: { name: "edgewarden", url: origin },
    environment: {
      cloudRegion: "self-hosted",
      vault: origin,
      api: `${origin}/api`,
      identity: `${origin}/identity`,
      notifications: `${origin}/notifications`,
      icons: `${origin}/icons`,
      fillAssistRules: `${origin}/fill-assist/`,
      sso: "",
    },
    push: {
      pushTechnology: 0,
      vapidPublicKey: null,
    },
    communication: null,
    settings: {
      disableUserRegistration: !registration.signupsAllowed,
      suppressOnboardingInterstitials: false,
    },
    featureStates: {
      "cipher-key-encryption":
        LIMITS.compatibility.cipherKeyEncryptionFeatureEnabled,
      "email-verification": sendEmailVerification,
      // Use the rewrap flow for clients that may share an account with older
      // clients that derive the master key directly from the login address.
      "pm-30806-self-service-change-email-command": false,
      "pm-27060-password-prelogin-from-sdk": true,
      "pm-31088-master-password-service-emit-salt": true,
      "key-rotation-improvements": false,
      "force-upgrade-v2-encryption": autoUpgradeV2,
      "fill-assist-targeting-rules": true,
      "pm-19051-send-email-verification": sendEmailVerification,
      "pm-19148-innovation-archive": true,
    },
    turnstile: {
      enabled: turnstileEnabled(env),
      siteKey: turnstileSiteKey(env),
    },
    registration: {
      signupsAllowed: registration.signupsAllowed,
      invitationsAllowed: registration.invitationsAllowed,
      bootstrapRequired,
      adminPasswordConfigured:
        !isDemoRuntime(env) && adminPasswordConfigured(env),
    },
    object: "config",
  };
}

export const getConfig = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const [state, sendEmailVerification, autoUpgradeV2] = await Promise.all([
    loadRegistrationState(db, c.env),
    sendEmailVerificationEnabled(db, c.env),
    !isDemoRuntime(c.env) && loadV2AutoUpgradePolicy(db),
  ]);
  const { userCount, bootstrapLock, policy: registration } = state;
  const bootstrapRequired =
    !isDemoRuntime(c.env) && userCount === 0 && !bootstrapLock;
  return c.json(
    configPayload(
      new URL(c.req.url).origin,
      c.env,
      bootstrapRequired,
      registration,
      sendEmailVerification,
      autoUpgradeV2,
    ),
  );
});

export const getVersion = factory.createHandlers(async (c) =>
  c.json({
    version: LIMITS.compatibility.bitwardenServerVersion,
    edgewardenVersion: EDGEWARDEN_VERSION,
  }),
);

export const getAlive = factory.createHandlers(async (c) => {
  c.header("Cache-Control", "no-store");
  try {
    await c.env.DB.prepare("SELECT 1").first();
    return c.json(new Date().toISOString());
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "health.liveness.failed",
        path: c.req.path,
        error: error instanceof Error ? error.message : String(error),
      }),
    );
    return c.json({ status: "unavailable" }, 503);
  }
});

export const getHealth = factory.createHandlers(async (c) => {
  try {
    if (!getSafeJwtSecret(c.env) || !c.env.DATA_ENCRYPTION_SECRET) {
      throw new Error("Required secrets are not configured");
    }
    if (!getBlobStorageKind(c.env)) {
      throw new Error("Attachment storage is not configured");
    }
    // Probe both the binding and the newest schema contract. LIMIT 0 avoids
    // reading user data while still failing when a migration is missing.
    await c.env.DB.prepare(
      `SELECT upload.expires_at, upload.uploader_id, upload.security_stamp, upload.organization_admin,
              upload.cipher_revision, attachment.storage_key, credential.provider_key_id,
              member.prior_active_status, emergency.recovery_reminded_at,
              send.max_access_count_override, send.access_policy_version,
              code.access_policy_version
       FROM attachment_uploads upload
       LEFT JOIN attachments attachment ON 0
       LEFT JOIN webauthn_credentials credential ON 0
       LEFT JOIN org_members member ON 0
       LEFT JOIN emergency_access emergency ON 0
       LEFT JOIN sends send ON 0
       LEFT JOIN send_recipient_codes code ON 0
       LIMIT 0`,
    ).run();
    return c.json({ status: "ok", edgewardenVersion: EDGEWARDEN_VERSION });
  } catch (error) {
    console.error("Readiness check failed", error);
    return c.json({ status: "unavailable" }, 503);
  }
});
