import { vValidator } from "@hono/valibot-validator";
import { isDemoRuntime } from "../demo/policy";
import { factory } from "../http/factory";
import { checkIpRateLimit } from "../middleware/rate-limit";
import {
  isPasswordWrappedV2Key,
  RegistrationFinishSchema,
  RegistrationStartSchema,
  RegistrationVerificationClickedSchema,
} from "../schemas/registration";
import { getUserByEmail } from "../services/db/users";
import { loadRegistrationState } from "../services/registration-policy";
import { turnstileEnabled } from "../services/turnstile";
import { getSafeJwtSecret } from "../utils/direct-upload";
import { createRegistrationToken, verifyRegistrationToken } from "../utils/jwt";
import { errorResponse } from "../utils/response";
import { createRegisteredAccount } from "./public";

const expired = () =>
  errorResponse("Registration token is invalid or expired.", 400);

export const startOfficialRegistration = factory.createHandlers(
  vValidator("json", RegistrationStartSchema),
  async (c) => {
    if (!(await checkIpRateLimit(c, "register")))
      return errorResponse("Too many registration attempts", 429);
    const { policy, userCount } = await loadRegistrationState(
      c.get("db"),
      c.env,
    );
    if (isDemoRuntime(c.env) || !policy.signupsAllowed || !userCount)
      return errorResponse("Registration is disabled", 403);
    if (turnstileEnabled(c.env))
      return errorResponse(
        "Complete the registration security check in the Edgewarden web vault.",
        403,
      );
    const secret = getSafeJwtSecret(c.env);
    if (!secret) return errorResponse("Server configuration error", 500);

    // Open registration permits direct issuance, as on Vaultwarden without signup email verification.
    const { email, name } = c.req.valid("json");
    c.header("Cache-Control", "no-store");
    return c.json(await createRegistrationToken(email, name ?? null, secret));
  },
);

export const verifyOfficialRegistration = factory.createHandlers(
  vValidator("json", RegistrationVerificationClickedSchema),
  async (c) => {
    if (!(await checkIpRateLimit(c, "register")))
      return errorResponse("Too many registration attempts", 429);
    const { email, emailVerificationToken } = c.req.valid("json");
    const secret = getSafeJwtSecret(c.env);
    if (!secret) return errorResponse("Server configuration error", 500);
    const claims = await verifyRegistrationToken(
      emailVerificationToken,
      secret,
    );
    if (claims?.email !== email || (await getUserByEmail(c.get("db"), email)))
      return expired();
    return c.body(null, 200);
  },
);

export const finishOfficialRegistration = factory.createHandlers(
  vValidator("json", RegistrationFinishSchema),
  async (c) => {
    if (!(await checkIpRateLimit(c, "register")))
      return errorResponse("Too many registration attempts", 429);
    const body = c.req.valid("json");
    const {
      email,
      masterPasswordAuthentication: auth,
      masterPasswordUnlock: unlock,
    } = body;
    const {
      emailVerificationToken,
      orgInviteToken,
      acceptEmergencyAccessInviteToken,
    } = body;
    if (
      [
        emailVerificationToken,
        orgInviteToken,
        acceptEmergencyAccessInviteToken,
      ].filter(Boolean).length !== 1
    )
      return expired();

    let invite: { kind: "organization" | "emergency"; id: string } | undefined;
    let name: string | undefined;
    if (emailVerificationToken) {
      const secret = getSafeJwtSecret(c.env);
      if (!secret) return errorResponse("Server configuration error", 500);
      const claims = await verifyRegistrationToken(
        emailVerificationToken,
        secret,
      );
      if (claims?.email !== email) return expired();
      name = claims.name ?? undefined;
    } else if (orgInviteToken && body.organizationUserId) {
      invite = { kind: "organization", id: body.organizationUserId };
    } else if (
      acceptEmergencyAccessInviteToken &&
      body.acceptEmergencyAccessId
    ) {
      invite = { kind: "emergency", id: body.acceptEmergencyAccessId };
    } else return expired();

    if ((auth && !unlock) || (unlock && !auth))
      return errorResponse(
        "Password authentication and unlock data are both required.",
        400,
      );
    if (
      auth &&
      unlock &&
      (auth.salt !== unlock.salt ||
        auth.kdf.kdfType !== unlock.kdf.kdfType ||
        auth.kdf.iterations !== unlock.kdf.iterations ||
        (auth.kdf.memory ?? null) !== (unlock.kdf.memory ?? null) ||
        (auth.kdf.parallelism ?? null) !== (unlock.kdf.parallelism ?? null) ||
        (body.masterPasswordHash &&
          body.masterPasswordHash !== auth.masterPasswordAuthenticationHash))
    )
      return errorResponse(
        "Password authentication and unlock data must match.",
        400,
      );

    const masterPasswordHash =
      auth?.masterPasswordAuthenticationHash ?? body.masterPasswordHash;
    const key = unlock?.masterKeyWrappedUserKey ?? body.userSymmetricKey;
    const kdf = unlock?.kdf.kdfType ?? body.kdf;
    const kdfIterations = unlock?.kdf.iterations ?? body.kdfIterations;
    const kdfMemory = unlock ? unlock.kdf.memory : body.kdfMemory;
    const kdfParallelism = unlock
      ? unlock.kdf.parallelism
      : body.kdfParallelism;
    if (!masterPasswordHash || !key || kdf == null || kdfIterations == null)
      return errorResponse("Password data is incomplete.", 400);
    if (
      kdf === 0
        ? kdfIterations > 2_000_000 ||
          kdfMemory != null ||
          kdfParallelism != null
        : kdfIterations > 10 ||
          (kdfMemory ?? 0) > 1024 ||
          (kdfParallelism ?? 0) > 16
    )
      return errorResponse("Unsupported key derivation settings.", 400);

    const { accountKeys } = body;
    const v2 = accountKeys?.signatureKeyPair ? accountKeys : undefined;
    const publicKey =
      accountKeys?.publicKeyEncryptionKeyPair?.publicKey ??
      (accountKeys && "accountPublicKey" in accountKeys
        ? accountKeys.accountPublicKey
        : undefined) ??
      body.userAsymmetricKeys?.publicKey;
    const encryptedPrivateKey =
      accountKeys?.publicKeyEncryptionKeyPair?.wrappedPrivateKey ??
      (accountKeys && "userKeyEncryptedAccountPrivateKey" in accountKeys
        ? accountKeys.userKeyEncryptedAccountPrivateKey
        : undefined) ??
      body.userAsymmetricKeys?.encryptedPrivateKey;
    if (!publicKey || !encryptedPrivateKey)
      return errorResponse("Account encryption keys are required.", 400);
    if (
      v2
        ? !unlock?.containedKeyId || !isPasswordWrappedV2Key(key)
        : encryptedPrivateKey.startsWith("7.")
    )
      return errorResponse("V2 account encryption data is incomplete.", 400);

    const response = await createRegisteredAccount(
      c,
      {
        email,
        name,
        masterPasswordHash,
        masterPasswordHint: body.masterPasswordHint ?? undefined,
        key,
        kdf,
        kdfIterations,
        kdfMemory,
        kdfParallelism,
        keys: { publicKey, encryptedPrivateKey },
        inviteCode:
          orgInviteToken ?? acceptEmergencyAccessInviteToken ?? undefined,
        captchaResponse: body.captchaResponse ?? undefined,
      },
      {
        salt: unlock?.salt ?? email,
        keyId: unlock?.containedKeyId,
        keys: v2,
        invite,
      },
    );
    return response.status === 204
      ? c.json({ object: "registerFinish" })
      : response;
  },
);
