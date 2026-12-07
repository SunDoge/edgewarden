import { vValidator } from "@hono/valibot-validator";
import { isDemoRuntime } from "../demo/policy";
import { factory } from "../http/factory";
import {
  checkAccountRateLimit,
  checkIpRateLimit,
} from "../middleware/rate-limit";
import { redactedValidationHook } from "../middleware/validation";
import {
  AccountActionVerificationSchema,
  DeleteRecoverSchema,
  DeleteRecoverTokenSchema,
} from "../schemas/accounts";
import { verifyAccountActionSecret } from "../services/account-action-verification";
import {
  deleteAccountData,
  lastOrganizationOwnerMessage,
} from "../services/account-deletion";
import { notifyRevokedAccountSessions } from "../services/account-logout";
import { auditRequestMetadata } from "../services/audit";
import { getUserByEmail, getUserById } from "../services/db/users";
import { escapeEmailHtml, scheduleTransactionalEmail } from "../services/email";
import {
  createAccountDeletionToken,
  verifyAccountDeletionToken,
} from "../utils/jwt";
import { errorResponse } from "../utils/response";

export const deleteAccount = factory.createHandlers(
  vValidator("json", AccountActionVerificationSchema, redactedValidationHook),
  async (c) => {
    const user = c.get("user");
    const verification = c.req.valid("json");
    if (!(await verifyAccountActionSecret(c, verification)))
      return errorResponse("User verification failed.", 400);
    const result = await deleteAccountData(
      c.get("db"),
      c.get("dbDialect"),
      user.id,
      {
        action: "account.delete",
        category: "auth",
        level: "warning",
        targetType: "user",
        targetId: user.id,
        metadata: {
          ...auditRequestMetadata(c.req.raw),
          authorization: verification.masterPasswordHash
            ? "password"
            : "email-otp",
        },
      },
      { email: user.email, securityStamp: user.security_stamp },
    );
    if (!result) return errorResponse(lastOrganizationOwnerMessage, 409);
    notifyRevokedAccountSessions(
      c,
      user.id,
      user.security_stamp,
      null,
      result.pushRegistrationIds,
    );
    return new Response(null, { status: 204 });
  },
);

export const sendAccountDeletionLink = factory.createHandlers(
  vValidator("json", DeleteRecoverSchema, redactedValidationHook),
  async (c) => {
    const { email } = c.req.valid("json");
    const scope = "account-deletion";
    if (
      !isDemoRuntime(c.env) &&
      (await checkIpRateLimit(c, scope)) &&
      (await checkAccountRateLimit(c, email, scope))
    ) {
      const link = new URL("/recover-delete", c.req.url);
      scheduleTransactionalEmail(
        c.executionCtx,
        c.env,
        async (_settings, db) => {
          const user = await getUserByEmail(db, email);
          if (user?.status !== "active" || user.deletion_requested_at !== null)
            return null;
          const token = await createAccountDeletionToken(
            user,
            c.env.JWT_SECRET,
          );
          link.hash = new URLSearchParams({
            userId: user.id,
            token,
          }).toString();
          const notice =
            "Deleting this account removes access to its personal vault. This link expires in 30 minutes. Ignore this message if you did not request it.";
          return {
            to: user.email,
            subject: "Confirm deletion of your Edgewarden account",
            text: `${notice}\n\n${link}`,
            html: `<p>${notice}</p><p><a href="${escapeEmailHtml(link.toString())}">Review account deletion</a></p>`,
            tag: "account-deletion",
          };
        },
      );
    }
    return c.body(null, 200);
  },
);

export const confirmAccountDeletion = factory.createHandlers(
  vValidator("json", DeleteRecoverTokenSchema, redactedValidationHook),
  async (c) => {
    const invalid = () =>
      errorResponse("The account deletion link is invalid or expired.", 400);
    if (isDemoRuntime(c.env)) return invalid();
    if (!(await checkIpRateLimit(c, "account-deletion")))
      return errorResponse("Too many requests. Try again later.", 429);
    const { userId, token } = c.req.valid("json");
    const proof = await verifyAccountDeletionToken(token, c.env.JWT_SECRET);
    if (!proof || proof.sub !== userId) return invalid();

    const db = c.get("db");
    const result = await deleteAccountData(
      db,
      c.get("dbDialect"),
      userId,
      {
        actorUserId: userId,
        action: "account.delete",
        category: "auth",
        level: "warning",
        targetType: "user",
        targetId: userId,
        metadata: {
          ...auditRequestMetadata(c.req.raw),
          authorization: "email",
        },
      },
      { email: proof.email, securityStamp: proof.sstamp },
    );
    if (!result) {
      const user = await getUserById(db, userId);
      return user?.status === "active" &&
        user.deletion_requested_at === null &&
        user.email === proof.email &&
        user.security_stamp === proof.sstamp
        ? errorResponse(lastOrganizationOwnerMessage, 409)
        : invalid();
    }
    notifyRevokedAccountSessions(
      c,
      userId,
      proof.sstamp,
      null,
      result.pushRegistrationIds,
    );
    return c.body(null, 200);
  },
);
