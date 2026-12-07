import { vValidator } from "@hono/valibot-validator";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { type Selectable, sql } from "kysely";
import { factory } from "../../http/factory";
import { redactedValidationHook } from "../../middleware/validation";
import {
  PasskeyAssertionOptionsSchema,
  PasskeyEncryptionSchema,
  PasskeyRegistrationSchema,
  PasskeySecretSchema,
} from "../../schemas/passkeys";
import {
  assertAccountPasskeyCredential,
  handleGetAccountPasskeyAssertionOptions,
} from "../../services/account-passkey-auth";
import { verifyAccountActionSecret } from "../../services/account-action-verification";
import {
  auditEventInsertQuery,
  auditRequestMetadata,
} from "../../services/audit";
import { sessionIdentityQuery } from "../../services/auth";
import {
  conditionalAccountPasskeyInsertQuery,
  conditionalWebauthnChallengeConsumptionQuery,
  conditionalWebauthnEncryptionRevisionQuery,
  conditionalWebauthnEncryptionUpdateQuery,
  webauthnCredentialRevisionQuery,
} from "../../services/db/batch";
import * as webauthnDb from "../../services/db/webauthn";
import type { WebauthnCredentials } from "../../types/db";
import {
  accountPasskeyCredentialToResponse,
  accountPasskeyPrfStatus,
  buildWebAuthnPrfOption,
  createAccountPasskeyToken,
  getAccountPasskeyRpConfig,
  isSerializedEncString,
  matchesPasskeyManagementAuthorization,
  normalizeAccountPasskeyName,
  normalizeRegistrationResponse,
  normalizeTransports,
  parseTransports,
  userIdToWebAuthnUserId,
  verifyAccountPasskeyToken,
} from "../../utils/account-passkeys";
import { bytesToBase64Url } from "../../utils/passkey";
import { errorResponse, jsonResponse } from "../../utils/response";
import { now } from "../../utils/time";

const MAX_ACCOUNT_PASSKEYS = 5;

function hasCompletePrfKeySet(body: Record<string, any>): boolean {
  return !!(
    body.encryptedUserKey &&
    body.encryptedPublicKey &&
    body.encryptedPrivateKey
  );
}

function readPrfKeySet(body: Record<string, any>): {
  encryptedUserKey: string | null;
  encryptedPublicKey: string | null;
  encryptedPrivateKey: string | null;
} {
  if (!hasCompletePrfKeySet(body)) {
    return {
      encryptedUserKey: null,
      encryptedPublicKey: null,
      encryptedPrivateKey: null,
    };
  }
  const encryptedUserKey = String(body.encryptedUserKey).trim();
  const encryptedPublicKey = String(body.encryptedPublicKey).trim();
  const encryptedPrivateKey = String(body.encryptedPrivateKey).trim();
  if (
    !isSerializedEncString(encryptedUserKey) ||
    !isSerializedEncString(encryptedPublicKey) ||
    !isSerializedEncString(encryptedPrivateKey)
  ) {
    throw new Error("Invalid encrypted key set");
  }
  return { encryptedUserKey, encryptedPublicKey, encryptedPrivateKey };
}

export const createAccountPasskey = factory.createHandlers(
  vValidator("json", PasskeyRegistrationSchema),
  async (c) => {
    const db = c.get("db");
    const user = c.get("user");
    const body = c.req.valid("json");

    const payload = await verifyAccountPasskeyToken(
      c.env.JWT_SECRET,
      String(body.token || ""),
      "CreateCredential",
      "login",
    );
    if (
      !payload ||
      payload.userId !== user.id ||
      !matchesPasskeyManagementAuthorization(payload, user)
    ) {
      return errorResponse(
        "Passkey challenge token is invalid or expired",
        400,
      );
    }

    const challengeBytes = new TextEncoder().encode(payload.challenge);
    const challengeHashBuf = await crypto.subtle.digest(
      "SHA-256",
      challengeBytes,
    );
    const challengeHash = bytesToBase64Url(new Uint8Array(challengeHashBuf));

    const currentCount =
      await webauthnDb.countAccountPasskeyCredentialsByUserId(db, user.id);
    if (currentCount >= MAX_ACCOUNT_PASSKEYS) {
      return errorResponse("Maximum passkey count reached", 400);
    }

    let prfKeySet: ReturnType<typeof readPrfKeySet>;
    try {
      prfKeySet = readPrfKeySet(body);
    } catch {
      return errorResponse("Invalid encrypted passkey key set", 400);
    }

    const registrationResponse = normalizeRegistrationResponse(
      body.deviceResponse,
    );
    if (!registrationResponse) {
      return errorResponse("Invalid passkey registration response", 400);
    }

    const { origins } = getAccountPasskeyRpConfig(c.req.raw, c.env);
    let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
    try {
      verification = await verifyRegistrationResponse({
        response: registrationResponse,
        expectedChallenge: payload.challenge,
        expectedOrigin: origins,
        expectedRPID: payload.rpId,
        requireUserPresence: true,
        requireUserVerification: true,
      });
    } catch {
      return errorResponse("Passkey registration could not be verified", 400);
    }

    if (!verification.verified) {
      return errorResponse("Passkey registration could not be verified", 400);
    }

    const existing = await webauthnDb.getAccountPasskeyCredentialByCredentialId(
      db,
      verification.registrationInfo.credential.id,
    );
    if (existing) {
      return errorResponse("Passkey is already registered", 409);
    }

    const ts = now();
    const supportsPrf = !!body.supportsPrf || hasCompletePrfKeySet(body);
    const transports = normalizeTransports(
      registrationResponse.response.transports,
    );
    const credentialId = crypto.randomUUID();
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");

    const credential = {
      id: credentialId,
      user_id: user.id,
      purpose: "login",
      name: normalizeAccountPasskeyName(body.name),
      public_key: bytesToBase64Url(
        verification.registrationInfo.credential.publicKey,
      ),
      credential_id: verification.registrationInfo.credential.id,
      counter: verification.registrationInfo.credential.counter,
      type: verification.registrationInfo.credentialType || "public-key",
      aa_guid: verification.registrationInfo.aaguid || null,
      transports: transports ? JSON.stringify(transports) : null,
      encrypted_user_key: prfKeySet.encryptedUserKey,
      encrypted_public_key: prfKeySet.encryptedPublicKey,
      encrypted_private_key: prfKeySet.encryptedPrivateKey,
      supports_prf: supportsPrf ? 1 : 0,
      mutation_token: crypto.randomUUID(),
      created_at: ts,
      updated_at: ts,
    };

    const [inserted, consumed] = await c.get("dbDialect").batch([
      conditionalAccountPasskeyInsertQuery(
        db,
        credential,
        user.security_stamp,
        MAX_ACCOUNT_PASSKEYS,
        challengeHash,
        ts,
        sql<boolean>`EXISTS ${session}`,
      ),
      conditionalWebauthnChallengeConsumptionQuery(db, {
        challengeHash,
        scope: "register",
        userId: user.id,
        credentialId: credential.credential_id,
        mutationToken: credential.mutation_token,
        timestamp: ts,
      }),
      webauthnCredentialRevisionQuery(db, user.id, credential.id, ts),
      auditEventInsertQuery(
        db,
        {
          actorUserId: user.id,
          action: "account.passkey.create",
          category: "system",
          level: "info",
          targetType: "accountPasskey",
          targetId: credential.id,
          metadata: {
            prfStatus: accountPasskeyPrfStatus(credential),
            ...auditRequestMetadata(c.req.raw),
          },
        },
        sql<boolean>`EXISTS (
						SELECT 1 FROM webauthn_credentials
						WHERE id = ${credential.id}
						  AND mutation_token = ${credential.mutation_token}
					)`,
        ts,
      ),
    ]);
    if (inserted.numAffectedRows !== 1n)
      return errorResponse(
        "Passkey settings changed or reached their limit",
        409,
      );
    if (consumed.numAffectedRows !== 1n)
      return errorResponse("Passkey challenge could not be consumed", 500);
    return jsonResponse(accountPasskeyCredentialToResponse(credential as any));
  },
);

// PUT /api/webauthn
export const updateAccountPasskeyEncryption = factory.createHandlers(
  vValidator("json", PasskeyEncryptionSchema),
  async (c) => {
    const db = c.get("db");
    const user = c.get("user");
    const body = c.req.valid("json");

    let prfKeySet: ReturnType<typeof readPrfKeySet>;
    try {
      prfKeySet = readPrfKeySet(body);
    } catch {
      return errorResponse("Invalid encrypted passkey key set", 400);
    }
    if (
      !prfKeySet.encryptedUserKey ||
      !prfKeySet.encryptedPublicKey ||
      !prfKeySet.encryptedPrivateKey
    ) {
      return errorResponse("Encrypted passkey key set is required", 400);
    }

    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const activeSession = sql<boolean>`EXISTS ${session}`;
    let assertion: Awaited<ReturnType<typeof assertAccountPasskeyCredential>>;
    try {
      assertion = await assertAccountPasskeyCredential(
        c.req.raw,
        c.env,
        db,
        c.get("dbDialect"),
        {
          token: String(body.token || ""),
          deviceResponse: body.deviceResponse,
          scope: "UpdateKeySet",
          expectedUserId: user.id,
          requires: activeSession,
        },
      );
    } catch (error: unknown) {
      return errorResponse(
        error instanceof Error && error.message
          ? error.message
          : "Passkey assertion failed",
        400,
      );
    }

    const ts = now();
    const mutationToken = crypto.randomUUID();
    const [updated] = await c.get("dbDialect").batch([
      conditionalWebauthnEncryptionUpdateQuery(
        db,
        assertion.credential,
        prfKeySet.encryptedUserKey,
        prfKeySet.encryptedPublicKey,
        prfKeySet.encryptedPrivateKey,
        mutationToken,
        ts,
        activeSession,
      ),
      conditionalWebauthnEncryptionRevisionQuery(
        db,
        user.id,
        assertion.credential.id,
        mutationToken,
        ts,
      ),
      auditEventInsertQuery(
        db,
        {
          actorUserId: user.id,
          action: "account.passkey.encryption.enable",
          category: "system",
          level: "info",
          targetType: "accountPasskey",
          targetId: assertion.credential.id,
          metadata: auditRequestMetadata(c.req.raw),
        },
        sql<boolean>`EXISTS (
						SELECT 1 FROM webauthn_credentials
						WHERE id = ${assertion.credential.id}
						  AND mutation_token = ${mutationToken}
					)`,
        ts,
      ),
    ]);
    if (updated.numAffectedRows !== 1n)
      return errorResponse(
        "Passkey encryption changed by another request",
        409,
      );

    return jsonResponse({ success: true });
  },
);

// POST /api/webauthn/:id/delete
export const deleteAccountPasskey = factory.createHandlers(
  vValidator("json", PasskeySecretSchema, redactedValidationHook),
  async (c) => {
    const db = c.get("db");
    const user = c.get("user");
    const id = c.get("accountPasskey").id;
    const body = c.req.valid("json");

    if (!(await verifyAccountActionSecret(c, body))) {
      return errorResponse("User verification failed", 400);
    }

    const timestamp = now();
    const session = sessionIdentityQuery(db, c.get("payload")).select("id");
    const activeSession = sql<boolean>`EXISTS ${session}`;
    const target = db
      .selectFrom("webauthn_credentials")
      .select("id")
      .where("id", "=", id)
      .where("user_id", "=", user.id)
      .where("purpose", "=", "login")
      .where(activeSession);
    const [, , deleted] = await c.get("dbDialect").batch([
      webauthnCredentialRevisionQuery(
        db,
        user.id,
        id,
        timestamp,
        activeSession,
      ),
      auditEventInsertQuery(
        db,
        {
          actorUserId: user.id,
          action: "account.passkey.delete",
          category: "system",
          level: "info",
          targetType: "accountPasskey",
          targetId: id,
          metadata: auditRequestMetadata(c.req.raw),
        },
        sql<boolean>`EXISTS ${target}`,
        timestamp,
      ),
      db.deleteFrom("webauthn_credentials").where("id", "in", target),
    ]);
    if (deleted.numAffectedRows !== 1n)
      return errorResponse("Passkey settings changed by another request", 409);

    return jsonResponse({ success: true });
  },
);

export function buildAccountPasskeyTokenUserDecryptionOption(
  credential: Selectable<WebauthnCredentials>,
) {
  return buildWebAuthnPrfOption(credential);
}
