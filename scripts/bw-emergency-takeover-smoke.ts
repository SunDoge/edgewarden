import assert from "node:assert/strict";
import type { SyncResponse } from "../packages/shared/types/api.ts";
import {
  importAccountPublicKey,
  wrapAccountUserKey,
} from "../apps/web/src/lib/services/account-key-rsa.ts";
import {
  decryptBw,
  deriveMasterKey,
  deriveMasterPasswordHash,
  encryptStr,
} from "../apps/web/src/lib/services/crypto.ts";
import {
  openEmergencyAccessKey,
  prepareEmergencyAccessPassword,
} from "../apps/web/src/lib/services/emergency-access-crypto.ts";
import {
  decryptSealedVaultItem,
  sealVaultItem,
  unlockPasswordWrappedVaultKey,
  unwrapVaultKey,
  vaultCoseKeyId,
} from "../apps/web/src/lib/services/vault-v2-crypto.ts";
import {
  type LocalAccount,
  type LocalAccountFixture,
  openLocalAccount,
} from "./bw-local-account-fixture.ts";

type Tokens = { access_token: string; refresh_token: string };
type Takeover = Parameters<typeof prepareEmergencyAccessPassword>[1] & {
  keyEncrypted: string;
};
type PasswordPrelogin = {
  salt: string;
  kdfSettings: {
    kdfType: number;
    iterations: number;
    memory: number | null;
    parallelism: number | null;
  };
};

export async function verifyEmergencyTakeover(
  fixture: LocalAccountFixture,
  legacyAccount: LocalAccount,
  contact: { email: string; masterPasswordHash: string; vaultKey: Uint8Array },
  bootstrapSecret: string,
) {
  assert.equal(new URL(fixture.server).hostname, "127.0.0.1");
  const request = (path: string, init?: RequestInit) =>
    fetch(new URL(path, fixture.server), {
      ...init,
      signal: AbortSignal.timeout(10_000),
    });
  const identity = (fields: Record<string, string>) =>
    request("/identity/connect/token", {
      method: "POST",
      body: new URLSearchParams({ client_id: "desktop", ...fields }),
    });
  const login = (email: string, hash: string) =>
    identity({
      grant_type: "password",
      username: email,
      password: hash,
      deviceIdentifier: crypto.randomUUID(),
      deviceName: "Emergency takeover fixture",
      deviceType: "8",
    });
  async function json<T>(response: Response, step: string): Promise<T> {
    assert(response.ok, `${step} returned HTTP ${response.status}`);
    return response.json() as Promise<T>;
  }
  const authed = (token: string, path: string, method = "GET", body?: object) =>
    request(path, {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const sync = async (token: string) =>
    json<SyncResponse>(await authed(token, "/api/sync"), "Vault sync");
  const prelogin = async (email: string) =>
    json<PasswordPrelogin>(
      await request("/identity/accounts/prelogin/password", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email }),
      }),
      "Password prelogin",
    );
  const contactTokens = await json<Tokens>(
    await login(contact.email, contact.masterPasswordHash),
    "Contact sign-in",
  );
  const contactToken = contactTokens.access_token;
  const contactVault = await sync(contactToken);
  const privateKey = contactVault.profile.privateKey;
  assert(privateKey, "Contact has an encrypted RSA private key");
  const { vaultKey: contactKey } = await openLocalAccount(
    { ...fixture, email: contact.email },
    contact,
  );

  for (const format of ["V1", "V2"] as const) {
    const accountFixture =
      format === "V1"
        ? fixture
        : {
            ...fixture,
            email: `bw-recovery-v2-${crypto.randomUUID()}@example.com`,
          };
    const account = await openLocalAccount(
      accountFixture,
      format === "V1"
        ? legacyAccount
        : {
            bootstrapSecret,
            kdf: { kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 },
          },
    );
    const { email } = accountFixture;
    const { vaultKey } = account;
    const originalParameters = await prelogin(email);
    assert.equal(
      originalParameters.kdfSettings.kdfType,
      format === "V1" ? 0 : 1,
    );
    const old = await json<Tokens>(
      await login(email, account.masterPasswordHash),
      "Owner sign-in",
    );
    const oldToken = old.access_token;
    const note = "Original encrypted note preserved after emergency takeover";
    const content =
      vaultKey.algorithm === "legacy"
        ? {
            name: await encryptStr(
              "Recovery fixture",
              vaultKey.encKey,
              vaultKey.macKey,
            ),
            notes: await encryptStr(note, vaultKey.encKey, vaultKey.macKey),
            secureNote: { type: 0 },
          }
        : {
            ...(await sealVaultItem(
              {
                name: "Recovery fixture",
                notes: note,
                typeData: { type: "secureNote", secureNoteType: 0 },
              },
              vaultKey,
            )),
            encryptedByKeyId: vaultCoseKeyId(vaultKey),
          };
    const item = await json<{ id: string }>(
      await authed(oldToken, "/api/ciphers", "POST", { ...content, type: 2 }),
      "Encrypted note creation",
    );
    const endpoint = "/api/emergency-access";
    const invited = await authed(oldToken, `${endpoint}/invite`, "POST", {
      email: contact.email,
      type: 0,
      waitTimeDays: 7,
    });
    assert.equal(invited.status, 200, "Contact invitation failed");
    const trusted = await json<{
      data: { id: string; email: string; granteeId: string }[];
    }>(await authed(oldToken, `${endpoint}/trusted`), "Trusted contacts");
    const grant = trusted.data.find((entry) => entry.email === contact.email);
    assert(grant, "Contact was not added");
    const updated = await json<{
      status: number;
      type: number;
      waitTimeDays: number;
    }>(
      await authed(oldToken, `${endpoint}/${grant.id}`, "PUT", {
        type: 1,
        waitTimeDays: 2,
      }),
      "Edit emergency access before confirmation",
    );
    assert.equal(updated.status, 1);
    assert.equal(updated.type, 1);
    assert.equal(updated.waitTimeDays, 2);
    const { publicKey } = await json<{ publicKey: string }>(
      await authed(oldToken, `/api/users/${grant.granteeId}/public-key`),
      "Contact public key",
    );
    const action = (operation: string, token: string, body?: object) =>
      authed(token, `${endpoint}/${grant.id}/${operation}`, "POST", body);
    const wrappedGrant = await wrapAccountUserKey(
      await importAccountPublicKey(publicKey),
      vaultKey,
    );
    assert.equal(
      (await action("confirm", oldToken, { key: wrappedGrant })).status,
      200,
    );
    assert.equal((await action("initiate", contactToken)).status, 200);
    assert.equal((await action("takeover", contactToken)).status, 403);
    assert.equal((await action("approve", oldToken)).status, 200);
    const takeover = await json<Takeover>(
      await action("takeover", contactToken),
      "Approved takeover",
    );
    const recovered = await openEmergencyAccessKey(
      takeover.keyEncrypted,
      privateKey,
      contactKey,
    );
    const password = `Recovery-${crypto.randomUUID()}-aA1!`;
    const data = await prepareEmergencyAccessPassword(
      password,
      takeover,
      recovered,
    );
    const newHash = data.authenticationData.masterPasswordAuthenticationHash;
    const changed = await action(
      "password",
      contactToken,
      format === "V1"
        ? {
            newMasterPasswordHash: newHash,
            key: data.unlockData.masterKeyWrappedUserKey,
          }
        : data,
    );
    assert.equal(
      changed.status,
      200,
      `${format} emergency password reset failed`,
    );
    assert.equal((await authed(oldToken, "/api/sync")).status, 401);
    assert.equal(
      (
        await identity({
          grant_type: "refresh_token",
          refresh_token: old.refresh_token,
        })
      ).status,
      400,
    );
    assert.equal((await login(email, account.masterPasswordHash)).status, 400);

    const recoveredParameters = await prelogin(email);
    assert.deepEqual(recoveredParameters, originalParameters);
    const { kdfType, iterations, memory, parallelism } =
      recoveredParameters.kdfSettings;
    const masterKey = await deriveMasterKey(
      password,
      recoveredParameters.salt,
      {
        kdf: kdfType,
        kdfIterations: iterations,
        kdfMemory: memory,
        kdfParallelism: parallelism,
      },
    );
    const current = await json<Tokens>(
      await login(email, await deriveMasterPasswordHash(masterKey, password)),
      "Recovered owner sign-in",
    );
    const after = await sync(current.access_token);
    assert(after.profile.key, "Account has a newly wrapped vault key");
    const unlocked = await unlockPasswordWrappedVaultKey(
      after.profile.key,
      masterKey,
    );
    const sameItem = after.ciphers.find(({ id }) => id === item.id);
    assert(sameItem, "The protected note survived takeover");
    if (unlocked.algorithm === "legacy") {
      assert.equal(format, "V1");
      assert(sameItem.notes);
      assert.equal(
        new TextDecoder().decode(
          await decryptBw(sameItem.notes, unlocked.encKey, unlocked.macKey),
        ),
        note,
      );
    } else {
      assert.equal(format, "V2");
      assert(vaultKey.algorithm !== "legacy" && sameItem.data && sameItem.key);
      assert.equal(vaultCoseKeyId(unlocked), vaultCoseKeyId(vaultKey));
      const plaintext = (await decryptSealedVaultItem(
        sameItem.data,
        await unwrapVaultKey(sameItem.key, unlocked),
      )) as { content: { notes: string } };
      assert.equal(plaintext.content.notes, note);
    }
    console.log(
      `[emergency takeover] ${format}: new password opens the original note and previous credentials are rejected`,
    );
  }
}
