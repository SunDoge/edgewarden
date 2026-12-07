import { safeParseJsonWithSchema } from "@edgewarden/shared";
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import type { Kysely, Selectable } from "kysely";
import * as v from "valibot";
import { keyedCredentialHash } from "../../services/credential-protection";
import type { D1Dialect } from "../../services/db/d1-dialect";
import * as webauthnDb from "../../services/db/webauthn";
import type { DB, Users } from "../../types/db";
import {
  createAccountPasskeyToken,
  getAccountPasskeyRpConfig,
  normalizeAuthenticationResponse,
  toSimpleWebAuthnCredential,
  verifyAccountPasskeyToken,
} from "../../utils/account-passkeys";
import { decodeBase64Url } from "../../utils/base64-url";
import { now } from "../../utils/time";
import { challengeHash } from "./shared";

type SecondFactorAccount = Pick<Selectable<Users>, "id" | "security_stamp">;
type ChallengeClient = { native: boolean; deviceIdentifier: string };
const clientDataSchema = v.object({
  challenge: v.pipe(v.string(), v.regex(/^[A-Za-z0-9_-]{43}$/)),
  topOrigin: v.optional(v.string()),
});

function connectorTopOrigin(origin: string | undefined, requestOrigin: string) {
  if (origin === undefined) return undefined;
  if (
    origin === requestOrigin ||
    origin === "file://" ||
    /^(?:chrome-extension|moz-extension|safari-web-extension):\/\/[a-z0-9-]+$/i.test(
      origin,
    )
  )
    return origin;
  throw new Error("Unexpected security key connector parent origin");
}

function nativeChallengeHash(
  secret: string,
  user: SecondFactorAccount,
  deviceIdentifier: string,
  rpId: string,
  challenge: string,
) {
  return keyedCredentialHash(secret, [
    "native-two-factor-webauthn",
    user.id,
    user.security_stamp,
    deviceIdentifier,
    rpId,
    challenge,
  ]);
}

export async function buildTwoFactorPasskeyAssertion(
  request: Request,
  env: CloudflareBindings,
  db: Kysely<DB>,
  user: SecondFactorAccount,
  client: ChallengeClient,
) {
  const credentials = await webauthnDb.listAccountPasskeyCredentialsByUserId(
    db,
    user.id,
    "twoFactor",
  );
  if (!credentials.length) return null;
  const { rpId } = getAccountPasskeyRpConfig(request, env);
  const options = await generateAuthenticationOptions({
    rpID: rpId,
    allowCredentials: credentials.map((item) => {
      const { id, transports } = toSimpleWebAuthnCredential(item);
      return { id, transports };
    }),
    userVerification: "required",
    timeout: 60_000,
  });
  const ts = now();
  await webauthnDb.saveAccountPasskeyChallenge(db, {
    challenge_hash: client.native
      ? await nativeChallengeHash(
          env.JWT_SECRET,
          user,
          client.deviceIdentifier,
          rpId,
          options.challenge,
        )
      : await challengeHash(options.challenge),
    scope: "action",
    user_id: user.id,
    expires_at: ts + 7 * 60,
    used_at: null,
    created_at: ts,
  });
  if (client.native) return { options };
  const token = await createAccountPasskeyToken(env.JWT_SECRET, {
    scope: "Authentication",
    challenge: options.challenge,
    userId: user.id,
    rpId,
    purpose: "twoFactor",
  });
  return { options, token };
}

export async function assertTwoFactorPasskey(
  request: Request,
  env: CloudflareBindings,
  db: Kysely<DB>,
  dialect: D1Dialect,
  user: SecondFactorAccount,
  client: ChallengeClient,
  input: unknown,
): Promise<void> {
  const rp = getAccountPasskeyRpConfig(request, env);
  let authenticatedChallenge: string;
  let storedChallenge: string;
  let expectedTopOrigin: string | undefined;
  let deviceResponse: unknown = input;
  if (client.native) {
    const response = normalizeAuthenticationResponse(input);
    const bytes = response && decodeBase64Url(response.response.clientDataJSON);
    const data =
      bytes &&
      safeParseJsonWithSchema(
        new TextDecoder().decode(bytes),
        clientDataSchema,
      );
    if (!data) throw new Error("Invalid two-factor passkey response");
    authenticatedChallenge = data.challenge;
    expectedTopOrigin = connectorTopOrigin(
      data.topOrigin,
      new URL(request.url).origin,
    );
    storedChallenge = await nativeChallengeHash(
      env.JWT_SECRET,
      user,
      client.deviceIdentifier,
      rp.rpId,
      data.challenge,
    );
    const liveChallenge = await db
      .selectFrom("webauthn_challenges")
      .select("challenge_hash")
      .where("challenge_hash", "=", storedChallenge)
      .where("scope", "=", "action")
      .where("user_id", "=", user.id)
      .where("used_at", "is", null)
      .where("expires_at", ">", now())
      .executeTakeFirst();
    if (!liveChallenge) throw new Error("Invalid two-factor passkey challenge");
  } else {
    const wrapper = v.safeParse(
      v.object({ token: v.string(), deviceResponse: v.unknown() }),
      input,
    );
    if (!wrapper.success)
      throw new Error("Invalid two-factor passkey response");
    const payload = await verifyAccountPasskeyToken(
      env.JWT_SECRET,
      wrapper.output.token,
      "Authentication",
      "twoFactor",
    );
    if (!payload || payload.userId !== user.id || payload.rpId !== rp.rpId)
      throw new Error("Invalid two-factor passkey challenge");
    authenticatedChallenge = payload.challenge;
    storedChallenge = await challengeHash(payload.challenge);
    deviceResponse = wrapper.output.deviceResponse;
  }
  const response = normalizeAuthenticationResponse(deviceResponse);
  if (!response) throw new Error("Invalid two-factor passkey response");
  const credential = await webauthnDb.getAccountPasskeyCredentialByCredentialId(
    db,
    response.rawId,
    "twoFactor",
  );
  if (!credential || credential.user_id !== user.id)
    throw new Error("Two-factor passkey is not registered");
  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge: authenticatedChallenge,
    expectedOrigin: rp.origins,
    expectedTopOrigin,
    expectedRPID: rp.rpId,
    credential: toSimpleWebAuthnCredential(credential),
    requireUserVerification: true,
    advancedFIDOConfig: { userVerification: "required" },
  });
  if (!verification.verified || !verification.authenticationInfo.userVerified)
    throw new Error("Two-factor passkey verification failed");
  if (
    !(await webauthnDb.claimVerifiedPasskeyAssertion(db, dialect, {
      challengeHash: storedChallenge,
      scope: "action",
      challengeUserId: user.id,
      credentialUserId: user.id,
      credentialId: credential.credential_id,
      expectedCounter: credential.counter,
      newCounter: verification.authenticationInfo.newCounter,
    }))
  )
    throw new Error("Two-factor passkey assertion was already used");
}
