import { vValidator } from "@hono/valibot-validator";
import type { Context } from "hono";
import { sql } from "kysely";
import * as v from "valibot";
import type { HonoEnv } from "../env";
import { factory } from "../http/factory";
import {
  checkAccountRateLimit,
  checkIpRateLimit,
} from "../middleware/rate-limit";
import { AccountActionVerificationSchema } from "../schemas/accounts";
import { notifyAccountLogout } from "../services/account-logout";
import { verifyAccountActionSecret } from "../services/account-action-verification";
import { approvedLoginRequest } from "../services/approved-login-request";
import { sessionIdentityQuery, verifyPassword } from "../services/auth";
import {
  decryptCredential,
  encryptCredential,
} from "../services/credential-protection";
import {
  conditionalTwoFactorSessionCleanupQueries,
  conditionalUserRevisionQuery,
} from "../services/db/batch";
import { getUserByEmail } from "../services/db/users";
import {
  loginEmailCodeMatch,
  loginEmailCodeProof,
  newDeviceVerificationEnabled,
  queueLoginEmailCode,
  recordInvalidLoginEmailCode,
} from "../services/login-email-codes";
import {
  createTwoFactorProviderToken,
  verifyTwoFactorProviderToken,
} from "../utils/jwt";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";
import { generateRecoveryCode } from "./two-factor";

const EMAIL_PROVIDER = 1;
const password = v.pipe(v.string(), v.minLength(1), v.maxLength(4096));
const email = v.pipe(
  v.string(),
  v.trim(),
  v.maxLength(254),
  v.email(),
  v.toLowerCase(),
);
const code = v.pipe(v.string(), v.trim(), v.regex(/^\d{6}$/));
const verificationFields = {
  secret: v.optional(password),
  masterPasswordHash: v.optional(password),
  userVerificationToken: v.optional(v.pipe(v.string(), v.maxLength(4096))),
};
const manageEmailSchema = v.object(verificationFields);
const enrollEmailSchema = v.object({ email, ...verificationFields });
const confirmEmailSchema = v.object({
  email,
  token: code,
  ...verificationFields,
});
const loginEmailSchema = v.object({
  email,
  ...verificationFields,
  authRequestId: v.optional(v.pipe(v.string(), v.maxLength(36))),
  authRequestAccessCode: v.optional(password),
});
const resendNewDeviceSchema = v.object({
  email,
  ...verificationFields,
  deviceIdentifier: v.optional(v.pipe(v.string(), v.trim(), v.maxLength(50))),
});

type VerificationFields = v.InferOutput<typeof manageEmailSchema>;

async function mayManageEmail(c: Context<HonoEnv>, body: VerificationFields) {
  const user = c.get("user");
  if (!(await checkIpRateLimit(c, "two-factor"))) return false;
  if (body.userVerificationToken) {
    const claims = await verifyTwoFactorProviderToken(
      body.userVerificationToken,
      c.env.JWT_SECRET,
    );
    return (
      claims?.provider === EMAIL_PROVIDER &&
      claims.sub === user.id &&
      claims.sstamp === user.security_stamp
    );
  }
  const secret = body.secret ?? body.masterPasswordHash;
  return Boolean(
    secret &&
      (await verifyPassword(secret, user.master_password_hash, user.email)),
  );
}

export const getEmailTwoFactor = factory.createHandlers(
  vValidator("json", AccountActionVerificationSchema),
  async (c) => {
    if (
      !(await checkIpRateLimit(c, "two-factor")) ||
      !(await verifyAccountActionSecret(c, c.req.valid("json")))
    )
      return errorResponse("User verification failed.", 400);
    const user = c.get("user");
    return c.json({
      email: user.two_factor_email,
      enabled: Boolean(user.two_factor_email),
      userVerificationToken: await createTwoFactorProviderToken(
        user.id,
        EMAIL_PROVIDER,
        user.security_stamp,
        c.env.JWT_SECRET,
      ),
      object: "twoFactorEmail",
    });
  },
);

export const sendEmailTwoFactorSetup = factory.createHandlers(
  vValidator("json", enrollEmailSchema),
  async (c) => {
    const body = c.req.valid("json");
    if (!(await mayManageEmail(c, body)))
      return errorResponse("User verification failed.", 400);
    const queued = await queueLoginEmailCode(
      c.executionCtx,
      c.get("db"),
      c.env,
      c.get("user"),
      {
        purpose: "enroll",
        scope: "",
        recipient: body.email,
      },
    );
    return queued
      ? c.body(null, 200)
      : errorResponse("Email delivery is unavailable.", 400);
  },
);

export const enableEmailTwoFactor = factory.createHandlers(
  vValidator("json", confirmEmailSchema),
  async (c) => {
    const body = c.req.valid("json");
    if (!(await mayManageEmail(c, body)))
      return errorResponse("User verification failed.", 400);
    const user = c.get("user");
    const db = c.get("db");
    const challenge = {
      purpose: "enroll",
      scope: "",
      recipient: body.email,
    } as const;
    const proof = await loginEmailCodeProof(
      c.env.JWT_SECRET,
      user,
      challenge,
      body.token,
    );
    const timestamp = now();
    const stamp = crypto.randomUUID();
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const recoveryCode = user.totp_recovery_code
      ? await decryptCredential(
          user.totp_recovery_code,
          c.env.DATA_ENCRYPTION_SECRET,
          "totp-recovery",
        )
      : generateRecoveryCode();
    const [updated] = await c.get("dbDialect").batch([
      db
        .updateTable("users")
        .set({
          two_factor_email: body.email,
          totp_recovery_code:
            user.totp_recovery_code ??
            (await encryptCredential(
              recoveryCode,
              c.env.DATA_ENCRYPTION_SECRET,
              "totp-recovery",
            )),
          security_stamp: stamp,
          updated_at: timestamp,
        })
        .where("id", "=", user.id)
        .where(({ exists }) => exists(session))
        .where((eb) =>
          eb.exists(
            db
              .selectFrom("login_email_codes")
              .select("proof")
              .where(loginEmailCodeMatch(user, challenge, timestamp))
              .where("proof", "=", proof),
          ),
        ),
      db
        .deleteFrom("login_email_codes")
        .where("user_id", "=", user.id)
        .where("security_stamp", "=", user.security_stamp)
        .where((eb) =>
          eb.exists(
            db
              .selectFrom("users")
              .select("id")
              .where("id", "=", user.id)
              .where("security_stamp", "=", stamp),
          ),
        ),
      ...conditionalTwoFactorSessionCleanupQueries(db, user.id, stamp),
      conditionalUserRevisionQuery(db, user.id, stamp, timestamp),
    ]);
    if (updated.numAffectedRows !== 1n) {
      await recordInvalidLoginEmailCode(
        db,
        user,
        challenge,
        proof,
        timestamp,
        sql<boolean>`EXISTS ${session}`,
      );
      return errorResponse("Invalid or expired setup code.", 400);
    }
    notifyAccountLogout(c);
    return c.json({
      email: body.email,
      enabled: true,
      recoveryCode,
      object: "twoFactorEmail",
    });
  },
);

export const disableEmailTwoFactor = factory.createHandlers(
  vValidator("json", manageEmailSchema),
  async (c) => {
    if (!(await mayManageEmail(c, c.req.valid("json"))))
      return errorResponse("User verification failed.", 400);
    const user = c.get("user");
    if (!user.two_factor_email) return c.body(null, 204);
    const db = c.get("db");
    const stamp = crypto.randomUUID();
    const timestamp = now();
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const [updated] = await c.get("dbDialect").batch([
      db
        .updateTable("users")
        .set({
          two_factor_email: null,
          security_stamp: stamp,
          updated_at: timestamp,
        })
        .where("id", "=", user.id)
        .where(({ exists }) => exists(session)),
      ...conditionalTwoFactorSessionCleanupQueries(db, user.id, stamp),
      conditionalUserRevisionQuery(db, user.id, stamp, timestamp),
    ]);
    if (updated.numAffectedRows !== 1n)
      return errorResponse("Account changed. Try again.", 409);
    notifyAccountLogout(c);
    return c.body(null, 204);
  },
);

export const sendEmailTwoFactorLogin = factory.createHandlers(
  vValidator("json", loginEmailSchema),
  async (c) => {
    const body = c.req.valid("json");
    if (
      !(await checkIpRateLimit(c, "two-factor")) ||
      !(await checkAccountRateLimit(c, body.email))
    )
      return errorResponse("Too many requests.", 429);
    const db = c.get("db");
    const user = await getUserByEmail(db, body.email);
    const secret = body.secret ?? body.masterPasswordHash;
    const valid =
      user &&
      (body.authRequestId && body.authRequestAccessCode
        ? await approvedLoginRequest(
            db,
            user.id,
            body.authRequestId,
            body.authRequestAccessCode,
          )
        : secret &&
          (await verifyPassword(
            secret,
            user.master_password_hash,
            user.email,
          )));
    if (!user?.two_factor_email || user.status !== "active" || !valid)
      return errorResponse("Cannot send two-factor email.", 400);
    const queued = await queueLoginEmailCode(c.executionCtx, db, c.env, user, {
      purpose: "email-login",
      scope: "",
      recipient: user.two_factor_email,
    });
    return queued
      ? c.body(null, 200)
      : errorResponse("Email delivery is unavailable.", 400);
  },
);

export const resendNewDeviceEmail = factory.createHandlers(
  vValidator("json", resendNewDeviceSchema),
  async (c) => {
    const body = c.req.valid("json");
    if (
      !(await checkIpRateLimit(c, "account-email")) ||
      !(await checkAccountRateLimit(c, body.email))
    )
      return c.body(null, 200);
    const db = c.get("db");
    const user = await getUserByEmail(db, body.email);
    const secret = body.secret ?? body.masterPasswordHash;
    if (
      user?.status !== "active" ||
      !user.verify_devices ||
      !secret ||
      !(await verifyPassword(secret, user.master_password_hash, user.email))
    )
      return c.body(null, 200);
    if (!(await newDeviceVerificationEnabled(db, c.env)))
      return c.body(null, 200);
    const challenges = db
      .selectFrom("login_email_codes")
      .select("scope")
      .where("user_id", "=", user.id)
      .where("security_stamp", "=", user.security_stamp)
      .where("purpose", "=", "new-device");
    const pending = await (body.deviceIdentifier
      ? challenges.where("scope", "=", body.deviceIdentifier)
      : challenges.orderBy("resend_at", "desc")
    ).executeTakeFirst();
    if (pending) {
      await queueLoginEmailCode(c.executionCtx, db, c.env, user, {
        purpose: "new-device",
        scope: pending.scope,
        recipient: user.email,
      });
    }
    return c.body(null, 200);
  },
);
