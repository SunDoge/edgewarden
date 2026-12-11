import { vValidator } from "@hono/valibot-validator";
import { isDemoRuntime } from "../demo/policy";
import { factory } from "../http/factory";
import { checkIpRateLimit } from "../middleware/rate-limit";
import {
  ChangeEmailSchema,
  ChangeEmailTokenSchema,
  VerifyEmailTokenSchema,
} from "../schemas/accounts";
import {
  accountEmailProof,
  createAccountEmailChallenge,
  currentAccountEmailChallenge,
  recordFailedEmailChallenge,
} from "../services/account-email-challenges";
import {
  notifyAccountLogout,
  notifyRevokedAccountSessions,
} from "../services/account-logout";
import {
  hashPasswordServer,
  usesRandomPasswordSalt,
  sessionIdentityQuery,
  verifyPassword,
} from "../services/auth";
import {
  conditionalRefreshTokenDeletionQuery,
  conditionalUserRevisionQuery,
} from "../services/db/batch";
import { sql } from "kysely";
import { getUserByEmail, getUserById } from "../services/db/users";
import {
  escapeEmailHtml,
  resolveEmailSettings,
  scheduleTransactionalEmail,
} from "../services/email";
import { errorResponse } from "../utils/response";
import { now } from "../utils/time";

const unavailable = () =>
  errorResponse("Account email delivery is unavailable.", 400);
const invalidToken = () =>
  errorResponse("The verification token is invalid or expired.", 400);

export const sendEmailVerification = factory.createHandlers(async (c) => {
  const user = c.get("user");
  if (user.email_verified === 1) return c.body(null, 200);
  const db = c.get("db");
  if (
    isDemoRuntime(c.env) ||
    !(await resolveEmailSettings(db, c.env)).activeProvider
  )
    return unavailable();
  const token = await createAccountEmailChallenge(
    db,
    c.env.JWT_SECRET,
    user,
    c.get("payload"),
    "verify",
    user.email,
  );
  if (!token) return c.body(null, 200);

  const link = new URL("/verify-email", c.req.url);
  link.hash = new URLSearchParams({ userId: user.id, token }).toString();
  scheduleTransactionalEmail(c.executionCtx, c.env, () => ({
    to: user.email,
    subject: "Verify your Edgewarden email address",
    text: `Open this link to verify your account email. It expires in one hour.\n\n${link}`,
    html: `<p><a href="${escapeEmailHtml(link.toString())}">Verify your email</a></p><p>This link expires in one hour.</p>`,
    tag: "account-email-verification",
  }));
  return c.body(null, 200);
});

export const verifyEmailToken = factory.createHandlers(
  vValidator("json", VerifyEmailTokenSchema),
  async (c) => {
    if (!(await checkIpRateLimit(c, "account-email")))
      return errorResponse("Too many requests. Try again later.", 429);
    const { userId, token } = c.req.valid("json");
    const db = c.get("db");
    const user = await getUserById(db, userId);
    if (
      !user ||
      user.status !== "active" ||
      user.deletion_requested_at !== null
    )
      return invalidToken();
    const timestamp = now();
    const proof = await accountEmailProof(
      c.env.JWT_SECRET,
      user,
      "verify",
      user.email,
      token,
    );
    const [updated] = await c.get("dbDialect").batch([
      db
        .updateTable("users")
        .set({ email_verified: 1, updated_at: timestamp })
        .where("id", "=", user.id)
        .where("email", "=", user.email)
        .where("security_stamp", "=", user.security_stamp)
        .where("email_verified", "=", 0)
        .where("status", "=", "active")
        .where("deletion_requested_at", "is", null)
        .where((eb) =>
          eb.exists(
            currentAccountEmailChallenge(
              db,
              user,
              "verify",
              user.email,
              timestamp,
            ).where("proof", "=", proof),
          ),
        ),
      sql`
        INSERT INTO user_revisions (user_id, revision_date)
        SELECT account.id, ${timestamp} FROM users account
        INNER JOIN account_email_challenges challenge ON challenge.user_id = account.id
        WHERE account.id = ${user.id} AND account.email_verified = 1 AND account.updated_at = ${timestamp}
          AND challenge.purpose = 'verify' AND challenge.proof = ${proof}
        ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
          user_revisions.revision_date + 1, excluded.revision_date)
      `.compile(db),
      db
        .deleteFrom("account_email_challenges")
        .where("user_id", "=", user.id)
        .where("purpose", "=", "verify")
        .where("proof", "=", proof)
        .where((eb) =>
          eb.exists(
            db
              .selectFrom("users")
              .select("id")
              .where("id", "=", user.id)
              .where("email", "=", user.email)
              .where("email_verified", "=", 1),
          ),
        ),
    ]);
    return updated.numAffectedRows === 1n ? c.body(null, 200) : invalidToken();
  },
);

export const sendChangeEmailToken = factory.createHandlers(
  vValidator("json", ChangeEmailTokenSchema),
  async (c) => {
    const user = c.get("user");
    const { masterPasswordHash, newEmail } = c.req.valid("json");
    if (!(await checkIpRateLimit(c, "account-email")))
      return errorResponse("Too many requests. Try again later.", 429);
    if (
      !(await verifyPassword(
        masterPasswordHash,
        user.master_password_hash,
        user.email,
      ))
    )
      return errorResponse("Invalid password.", 400);
    if (newEmail === user.email)
      return errorResponse("Enter a different email address.", 400);
    const db = c.get("db");
    if (
      isDemoRuntime(c.env) ||
      !(await resolveEmailSettings(db, c.env)).activeProvider
    )
      return unavailable();
    if (await getUserByEmail(db, newEmail)) {
      // Mirror the public shape for unused addresses. Only the current address gets a notice.
      scheduleTransactionalEmail(c.executionCtx, c.env, () => ({
        to: user.email,
        subject: "Edgewarden email change could not be started",
        text: "The requested email address is unavailable.",
        html: "<p>The requested email address is unavailable.</p>",
        tag: "account-email-change-unavailable",
      }));
      return c.body(null, 200);
    }
    const code = await createAccountEmailChallenge(
      db,
      c.env.JWT_SECRET,
      user,
      c.get("payload"),
      "change",
      newEmail,
    );
    if (code) {
      const text =
        "Enter this code in Edgewarden to change your account email. It expires in 15 minutes.";
      scheduleTransactionalEmail(c.executionCtx, c.env, () => ({
        to: newEmail,
        subject: "Your Edgewarden email change code",
        text: `${text}\n\n${code}`,
        html: `<p>${text}</p><p><strong>${code}</strong></p>`,
        tag: "account-email-change-code",
      }));
    }
    return c.body(null, 200);
  },
);

export const changeAccountEmail = factory.createHandlers(
  vValidator("json", ChangeEmailSchema),
  async (c) => {
    const user = c.get("user");
    const { masterPasswordHash, newEmail, newMasterPasswordHash, key, token } =
      c.req.valid("json");
    if (!(await checkIpRateLimit(c, "account-email")))
      return errorResponse("Too many requests. Try again later.", 429);
    if (
      !(await verifyPassword(
        masterPasswordHash,
        user.master_password_hash,
        user.email,
      ))
    )
      return errorResponse("Invalid password.", 400);
    if (newEmail === user.email || isDemoRuntime(c.env)) return invalidToken();

    const db = c.get("db");
    const session = c.get("payload");
    const activeSession = sessionIdentityQuery(db, session).select("id");
    const newHash =
      !newMasterPasswordHash &&
      usesRandomPasswordSalt(user.master_password_hash)
        ? user.master_password_hash
        : await hashPasswordServer(newMasterPasswordHash ?? masterPasswordHash);
    const newStamp = crypto.randomUUID();
    const timestamp = now();
    const proof = await accountEmailProof(
      c.env.JWT_SECRET,
      user,
      "change",
      newEmail,
      token,
    );
    const changedUser = () =>
      db
        .selectFrom("users")
        .select("id")
        .where("id", "=", user.id)
        .where("security_stamp", "=", newStamp);

    const [updated] = await c.get("dbDialect").batch([
      db
        .updateTable("users")
        .set({
          email: newEmail,
          email_verified: 1,
          master_password_hash: newHash,
          // Modern clients keep their existing cryptographic salt. Legacy
          // clients can replace the wrapped key and derive using the new address.
          master_password_salt: key
            ? newEmail
            : (user.master_password_salt ?? user.email),
          ...(key ? { key } : {}),
          security_stamp: newStamp,
          updated_at: timestamp,
        })
        .where("id", "=", user.id)
        .where("email", "=", user.email)
        .where("master_password_hash", "=", user.master_password_hash)
        .where(({ exists }) => exists(activeSession))
        .where("account_key_rotation_id", "is", user.account_key_rotation_id)
        .where("user_key_id", "is", user.user_key_id)
        .where((eb) =>
          eb.exists(
            currentAccountEmailChallenge(
              db,
              user,
              "change",
              newEmail,
              timestamp,
            ).where("proof", "=", proof),
          ),
        )
        .where((eb) =>
          eb.not(
            eb.exists(
              db
                .selectFrom("users as other_user")
                .select("other_user.id")
                .where("other_user.email", "=", newEmail),
            ),
          ),
        )
        .where((eb) =>
          eb.not(
            eb.exists(
              db
                .selectFrom("org_members as own")
                .innerJoin("org_members as other", "other.org_id", "own.org_id")
                .select("own.id")
                .where("own.user_id", "=", user.id)
                .whereRef("other.id", "!=", "own.id")
                .where("other.email", "=", newEmail),
            ),
          ),
        ),
      db
        .updateTable("org_members")
        .set({
          email: newEmail,
          updated_at: timestamp,
          mutation_token: crypto.randomUUID(),
        })
        .where("user_id", "=", user.id)
        .where((eb) => eb.exists(changedUser())),
      db
        .deleteFrom("account_email_challenges")
        .where("user_id", "=", user.id)
        .where("security_stamp", "=", user.security_stamp)
        .where((eb) => eb.exists(changedUser())),
      conditionalRefreshTokenDeletionQuery(db, user.id, newStamp),
      conditionalUserRevisionQuery(db, user.id, newStamp, timestamp),
    ]);
    if (updated.numAffectedRows !== 1n) {
      await recordFailedEmailChallenge(
        db,
        user,
        session,
        "change",
        newEmail,
        proof,
        timestamp,
      );
      return invalidToken();
    }
    if (key) notifyRevokedAccountSessions(c, user.id, user.security_stamp);
    else notifyAccountLogout(c);
    scheduleTransactionalEmail(c.executionCtx, c.env, () => ({
      to: user.email,
      subject: "Your Edgewarden account email changed",
      text: "The sign-in email for your Edgewarden account was changed. If you did not request this change, contact your server administrator.",
      html: "<p>The sign-in email for your Edgewarden account was changed. If you did not request this change, contact your server administrator.</p>",
      tag: "account-email-changed",
    }));
    return c.body(null, 200);
  },
);
