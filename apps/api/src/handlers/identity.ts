import { vValidator } from "@hono/valibot-validator";
import { deleteCookie, getCookie } from "hono/cookie";
import { LIMITS } from "../config";
import { factory } from "../http/factory";
import { PreloginSchema } from "../schemas/identity";
import * as refreshTokensDb from "../services/db/refresh-tokens";
import * as usersDb from "../services/db/users";
import { handleGetAccountPasskeyAssertionOptions } from "./account-passkeys";
import {
  accountHeader,
  selectedCookieAccount,
  webRefreshCookieName,
} from "./identity-token-helpers";

// POST /identity/accounts/prelogin
export const prelogin = factory.createHandlers(
  vValidator("json", PreloginSchema),
  async (c) => {
    const { email } = c.req.valid("json");
    const db = c.get("db");
    const user = await usersDb.getUserByEmail(db, email);
    const kdfType = user?.kdf_type ?? 0;
    const kdfIterations =
      user?.kdf_iterations ?? LIMITS.auth.defaultKdfIterations;
    return c.json({
      kdf: kdfType,
      kdfIterations,
      kdfMemory: user?.kdf_memory ?? null,
      kdfParallelism: user?.kdf_parallelism ?? null,
      kdfSettings: {
        kdfType,
        iterations: kdfIterations,
        memory: user?.kdf_memory ?? null,
        parallelism: user?.kdf_parallelism ?? null,
      },
      salt: user?.master_password_salt ?? email.toLowerCase(),
    });
  },
);

export const getPasskeyAssertionOptions = factory.createHandlers(
  handleGetAccountPasskeyAssertionOptions,
);

export { connectToken } from "./identity-token";
// POST /identity/connect/revocation
export const revokeToken = factory.createHandlers(async (c) => {
  const db = c.get("db");
  const accountId = selectedCookieAccount(c.req.header(accountHeader));
  if (accountId === null) return c.body(null, 400);
  const cookieName = webRefreshCookieName(c.req.url, accountId);
  const token = c.get("revocationToken") || getCookie(c, cookieName);
  if (token) await refreshTokensDb.deleteRefreshToken(db, token);
  deleteCookie(c, cookieName, {
    path: "/",
    secure: new URL(c.req.url).protocol === "https:",
  });
  return new Response(null, { status: 200 });
});
