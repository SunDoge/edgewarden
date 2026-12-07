import assert from "node:assert/strict";
import {
  deriveMasterKey,
  deriveMasterPasswordHash,
  hkdfExpand,
} from "../apps/web/src/lib/services/crypto.ts";
import {
  buildAccountPasskeyPrfKeySetFromPrfKey,
  unlockVaultKeyWithAccountPasskeyPrf,
} from "../apps/web/src/lib/services/passkeys.ts";
import { createV2RegistrationKeys } from "../apps/web/src/lib/services/v2-account-registration.ts";
import {
  decryptV2VaultText,
  encryptV2VaultText,
  unlockPasswordWrappedVaultKey,
  vaultCoseKeyId,
} from "../apps/web/src/lib/services/vault-v2-crypto.ts";
import { withAccountSdk } from "./bw-sdk-fixture.ts";
import { withVirtualAuthenticator } from "./bw-security-key-smoke.ts";

export async function verifyAccountPasskey(
  server: string,
  certificatePath: string,
  rotateAccount: boolean,
) {
  await withVirtualAuthenticator(
    server,
    certificatePath,
    async ({ page, origin }) => {
      const email = `passkey-prf-${crypto.randomUUID()}@example.test`;
      const password = `PasskeyFixture-${crypto.randomUUID()}`;
      const masterKey = await deriveMasterKey(password, email, 600_000);
      const masterPasswordHash = await deriveMasterPasswordHash(
        masterKey,
        password,
      );
      const registration = await createV2RegistrationKeys(masterKey);
      const vaultKey = await unlockPasswordWrappedVaultKey(
        registration.key,
        masterKey,
      );
      assert(vaultKey.algorithm !== "legacy");
      const request = (path: string, init?: RequestInit) =>
        fetch(new URL(path, origin), {
          ...init,
          signal: AbortSignal.timeout(5_000),
        });
      const jsonRequest = (
        path: string,
        body: object,
        accessToken?: string,
        method = "POST",
      ) =>
        request(path, {
          method,
          body: JSON.stringify(body),
          headers: {
            "content-type": "application/json",
            ...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}),
          },
        });
      assert.equal(
        (
          await jsonRequest("/api/edgewarden/accounts/register", {
            email,
            masterPasswordHash,
            ...registration,
            kdf: 0,
            kdfIterations: 600_000,
          })
        ).status,
        204,
        "V2 fixture registration failed",
      );
      const login = (body: Record<string, string>) =>
        request("/identity/connect/token", {
          method: "POST",
          body: new URLSearchParams({
            client_id: "desktop",
            deviceType: "8",
            ...body,
          }),
        });
      const passwordDeviceId = crypto.randomUUID();
      const loginWithPassword = async () => {
        const response = await login({
          grant_type: "password",
          username: email,
          password: masterPasswordHash,
          deviceIdentifier: passwordDeviceId,
        });
        assert.equal(response.status, 200, "V2 password sign-in failed");
        return response.json();
      };
      let {
        access_token: passwordAccessToken,
        refresh_token: passwordRefreshToken,
      } = await loginWithPassword();
      let passwordAuth = { authorization: `Bearer ${passwordAccessToken}` };
      const folderName = "Encrypted before enrolling a passkey";
      const createdFolder = await jsonRequest(
        "/api/folders",
        {
          name: await encryptV2VaultText(folderName, vaultKey),
        },
        passwordAccessToken,
      );
      assert.equal(
        createdFolder.status,
        200,
        "Could not create the encrypted folder",
      );
      const { id: folderId } = await createdFolder.json();

      const attestationResponse = await jsonRequest(
        "/api/webauthn/attestation-options",
        {
          masterPasswordHash,
        },
        passwordAccessToken,
      );
      assert.equal(
        attestationResponse.status,
        200,
        "Could not start passkey enrollment",
      );
      const attestation = await attestationResponse.json();
      const enrolled = await page.evaluate(async (options: any) => {
        const publicKey =
          PublicKeyCredential.parseCreationOptionsFromJSON(options);
        publicKey.extensions = { prf: {} };
        const credential = await navigator.credentials.create({
          publicKey,
          signal: AbortSignal.timeout(10_000),
        });
        if (!(credential instanceof PublicKeyCredential))
          throw new Error("No account passkey");
        const { id, rawId, type, response } = credential.toJSON();
        return {
          credential: { id, rawId, type, response },
          supportsPrf: credential.getClientExtensionResults().prf?.enabled,
        };
      }, attestation.options);
      assert(
        enrolled.supportsPrf,
        "The virtual authenticator did not enable PRF",
      );
      const getAssertion = (options: any) =>
        page.evaluate(async (options: any) => {
          const publicKey =
            PublicKeyCredential.parseRequestOptionsFromJSON(options);
          const salt = await crypto.subtle.digest(
            "SHA-256",
            new TextEncoder().encode("passwordless-login"),
          );
          publicKey.extensions = { prf: { eval: { first: salt } } };
          const credential = await navigator.credentials.get({
            publicKey,
            signal: AbortSignal.timeout(10_000),
          });
          if (!(credential instanceof PublicKeyCredential))
            throw new Error("No account passkey assertion");
          const output =
            credential.getClientExtensionResults().prf?.results?.first;
          if (!output) throw new Error("The passkey returned no PRF output");
          const { id, rawId, type, response } = credential.toJSON();
          return {
            credential: { id, rawId, type, response },
            output: Array.from(new Uint8Array(output)),
          };
        }, options);
      const prfKey = async (output: number[]) => {
        const raw = Uint8Array.from(output);
        const [enc, mac] = await Promise.all([
          hkdfExpand(raw, "enc", 32),
          hkdfExpand(raw, "mac", 32),
        ]);
        return Uint8Array.of(...enc, ...mac);
      };
      const enrollmentAssertion = await getAssertion({
        challenge: attestation.options.challenge,
        rpId: attestation.options.rp.id,
        userVerification: "required",
        allowCredentials: [{ type: "public-key", id: enrolled.credential.id }],
      });
      const keySet = await buildAccountPasskeyPrfKeySetFromPrfKey(
        await prfKey(enrollmentAssertion.output),
        vaultKey,
      );
      const create = await jsonRequest(
        "/api/webauthn",
        {
          name: "Chromium PRF test",
          token: attestation.token,
          deviceResponse: enrolled.credential,
          supportsPrf: enrolled.supportsPrf,
          ...keySet,
        },
        passwordAccessToken,
      );
      assert.equal(
        create.status,
        200,
        "The PRF passkey could not be registered",
      );
      assert.equal(
        (await request("/api/sync", { headers: passwordAuth })).status,
        200,
        "Adding a passkey signed out a password session",
      );
      const passkey = await create.json();
      assert.equal(
        passkey.prfStatus,
        0,
        "Registered passkey has no unlock material",
      );

      const configurationResponse = await jsonRequest(
        "/api/webauthn/assertion-options",
        { masterPasswordHash, credentialId: passkey.id },
        passwordAccessToken,
      );
      assert.equal(configurationResponse.status, 200);
      const configuration = await configurationResponse.json();
      const configurationAssertion = await getAssertion(configuration.options);
      const configureBody = {
        token: configuration.token,
        deviceResponse: configurationAssertion.credential,
        ...(await buildAccountPasskeyPrfKeySetFromPrfKey(
          await prfKey(configurationAssertion.output),
          vaultKey,
        )),
      };
      const configure = () =>
        jsonRequest("/api/webauthn", configureBody, passwordAccessToken, "PUT");
      assert.equal((await configure()).status, 200, "Passkey setup failed");
      assert.equal((await configure()).status, 400, "Setup assertion replayed");

      const passkeyAssertion = async () => {
        const options = await request(
          "/identity/accounts/webauthn/assertion-options",
        );
        assert.equal(options.status, 200);
        const loginOptions = await options.json();
        const assertion = await getAssertion(loginOptions.options);
        return {
          assertion,
          fields: {
            grant_type: "webauthn",
            token: loginOptions.token,
            deviceIdentifier: crypto.randomUUID(),
            deviceResponse: JSON.stringify(assertion.credential),
          },
        };
      };
      const { assertion, fields } = await passkeyAssertion();
      const passkeyLogin = await login(fields);
      assert.equal(passkeyLogin.status, 200, "Passkey sign-in failed");
      let session = await passkeyLogin.json();
      const unlocked = await unlockVaultKeyWithAccountPasskeyPrf(
        await prfKey(assertion.output),
        session.userDecryptionOptions.WebAuthnPrfOption,
      );
      assert(unlocked.algorithm !== "legacy");
      assert.equal(vaultCoseKeyId(unlocked), registration.v2.userKeyId);
      assert.deepEqual(unlocked.bytes, vaultKey.bytes);
      let auth = { authorization: `Bearer ${session.access_token}` };
      const sync = await request("/api/sync", { headers: auth });
      assert.equal(sync.status, 200);
      const { folders } = await sync.json();
      const encryptedFolder = folders.find(
        ({ id }: { id: string }) => id === folderId,
      );
      assert(encryptedFolder, "The original folder was missing from sync");
      assert.equal(
        await decryptV2VaultText(encryptedFolder.name, unlocked),
        folderName,
      );
      assert.equal(
        (await login(fields)).status,
        400,
        "The login assertion could be replayed",
      );
      console.log(
        "[bw account passkey] Chromium PRF unlocked the same V2 vault and decrypted its existing folder",
      );

      const listed = await request("/api/webauthn", { headers: auth });
      assert.equal(listed.status, 200);
      const list = await listed.json();
      assert.deepEqual(
        list.data.map(({ id }: { id: string }) => id),
        [passkey.id],
      );
      assert.equal(
        list.data[0].encryptedUserKey,
        configureBody.encryptedUserKey,
      );
      for (const response of [attestation, passkey, list, list.data[0]]) {
        assert(
          Object.keys(response).every((field) => /^[a-z]/.test(field)),
          "Passkey response contains duplicate PascalCase aliases",
        );
      }
      console.log(
        "[bw account passkey] Verified canonical passkey management response fields",
      );
      if (rotateAccount) {
        const state = await request("/api/sync", { headers: passwordAuth });
        assert.equal(state.status, 200);
        const previous = await state.json();
        const config = await request("/api/config");
        assert.equal(config.status, 200);
        await withAccountSdk(
          { server: origin, email, password },
          passwordAccessToken,
          (await config.json()).featureStates,
          previous,
          async (sdk) => {
            const management = sdk.user_crypto_management();
            try {
              await management.rotate_user_keys({
                key_rotation_method: { Password: { password } },
                trusted_emergency_access_public_keys: [],
                trusted_organization_public_keys: [],
                upgrade_token_action: "CreateIfNeeded",
              });
            } finally {
              management.free();
            }
          },
        );
        for (const headers of [passwordAuth, auth]) {
          assert.equal(
            (await request("/api/sync", { headers })).status,
            401,
            "Key rotation did not revoke the old session",
          );
        }
        for (const refreshToken of [
          passwordRefreshToken,
          session.refresh_token,
        ]) {
          assert(refreshToken, "Login did not issue a refresh token");
          const refresh = await login({
            grant_type: "refresh_token",
            refresh_token: refreshToken,
          });
          assert.equal(
            refresh.status,
            400,
            "An old session could still refresh",
          );
          assert.equal((await refresh.json()).error, "invalid_grant");
        }
        const reasserted = await passkeyAssertion();
        const rotatedLogin = await login(reasserted.fields);
        assert.equal(
          rotatedLogin.status,
          200,
          "The existing passkey could not sign in after rotation",
        );
        session = await rotatedLogin.json();
        auth = { authorization: `Bearer ${session.access_token}` };
        const rotatedVaultKey = await unlockVaultKeyWithAccountPasskeyPrf(
          await prfKey(reasserted.assertion.output),
          session.userDecryptionOptions.WebAuthnPrfOption,
        );
        assert(rotatedVaultKey.algorithm !== "legacy");
        assert.notEqual(
          vaultCoseKeyId(rotatedVaultKey),
          registration.v2.userKeyId,
        );
        const rotatedSync = await request("/api/sync", { headers: auth });
        assert.equal(rotatedSync.status, 200);
        const { folders, userDecryption } = await rotatedSync.json();
        assert.equal(vaultCoseKeyId(rotatedVaultKey), userDecryption.userKeyId);
        const folder = folders.find(
          ({ id }: { id: string }) => id === folderId,
        );
        assert(folder);
        assert.equal(
          await decryptV2VaultText(folder.name, rotatedVaultKey),
          folderName,
        );
        ({
          access_token: passwordAccessToken,
          refresh_token: passwordRefreshToken,
        } = await loginWithPassword());
        passwordAuth = { authorization: `Bearer ${passwordAccessToken}` };
        console.log(
          "[bw account passkey] An existing PRF passkey unlocked the rotated vault key",
        );
      }
      const deleted = await jsonRequest(
        `/api/webauthn/${passkey.id}/delete`,
        { masterPasswordHash },
        session.access_token,
      );
      assert.equal(deleted.status, 200);
      for (const headers of [passwordAuth, auth]) {
        assert.equal(
          (await request("/api/sync", { headers })).status,
          200,
          "Removing the passkey ended an existing session",
        );
      }
      const updatedList = await request("/api/webauthn", { headers: auth });
      assert.equal(updatedList.status, 200);
      assert.deepEqual((await updatedList.json()).data, []);
      assert.equal(
        (
          await login({
            grant_type: "refresh_token",
            refresh_token: passwordRefreshToken,
          })
        ).status,
        200,
        "Passkey management revoked the password session's refresh token",
      );
      const afterDelete = await passkeyAssertion();
      assert.equal(
        (await login(afterDelete.fields)).status,
        400,
        "The deleted passkey could still sign in",
      );
      console.log(
        "[bw account passkey] Adding and removing the passkey preserved sessions and blocked new logins with the removed key",
      );
    },
    true,
  );
}
