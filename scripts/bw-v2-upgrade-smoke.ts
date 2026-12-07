import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  deriveMasterKey,
  deriveMasterPasswordHash,
} from "../apps/web/src/lib/services/crypto.ts";
import {
  encryptV2VaultText,
  sealVaultItem,
  unlockPasswordWrappedVaultKey,
  vaultCoseKeyId,
} from "../apps/web/src/lib/services/vault-v2-crypto.ts";

import { loadSdk, withAccountSdk } from "./bw-sdk-fixture.ts";
const {
  BW_SERVER: server,
  BW_EMAIL: email,
  BW_PASSWORD: password,
  BW_COMPAT_ORG_ID: organizationId,
  BW_COMPAT_MEMBER_EMAIL: memberEmail,
} = process.env;
assert(server && email && password, "Run from the local compatibility harness");
assert(
  ["localhost", "127.0.0.1", "[::1]"].includes(new URL(server).hostname),
  "The upgrade probe must use a disposable loopback Worker",
);
const workspace = await mkdtemp(join(tmpdir(), "edgewarden-bw-v2-"));
const exec = promisify(execFile);
const fixture = { server, email, password };

async function bw(profile: string, args: string[], session = "") {
  try {
    const result = await exec("bw", args, {
      env: {
        ...process.env,
        BITWARDENCLI_APPDATA_DIR: join(workspace, profile),
        BW_NOINTERACTION: "true",
        BW_SESSION: session,
      },
      timeout: 60_000,
    });
    return result.stdout.trim();
  } catch (error) {
    const failure = error as { code?: string | number; stderr?: string };
    const reason = failure.stderr?.match(
      /not logged in|vault is locked|not found|decryption failed|unable to decrypt/i,
    )?.[0];
    throw new Error(
      `bw ${args[0]} failed (${reason ?? failure.code ?? "timeout"})`,
    );
  }
}

async function api(path: string, init?: RequestInit) {
  const response = await fetch(new URL(path, server), init);
  assert(response.ok, `${path} returned HTTP ${response.status}`);
  return response.json();
}

const token = (fields: Record<string, string>) =>
  api("/identity/connect/token", {
    method: "POST",
    body: new URLSearchParams(fields),
  });

const encode = (value: object) =>
  Buffer.from(JSON.stringify(value)).toString("base64");

async function login(profile: string, account = email!) {
  await bw(profile, ["config", "server", server!]);
  const session = await bw(profile, [
    "login",
    account,
    "--passwordenv",
    "BW_PASSWORD",
    "--raw",
  ]);
  assert(session, "CLI login must return a session");
  return session;
}

async function verifySdkPasswordLogin(format: "V1" | "V2") {
  const { ManagedSettingsClient, PasswordManagerClient } = loadSdk();
  const settings = new ManagedSettingsClient();
  const sdk = new PasswordManagerClient(
    { get_access_token: async () => null },
    { identityUrl: `${server}/identity`, apiUrl: `${server}/api` },
    settings,
  );
  const auth = sdk.auth();
  const login = auth.login();
  try {
    const preloginResponse = await login.get_password_prelogin(email);
    const result = await login
      .login_via_password({
        email,
        password,
        preloginResponse,
        loginRequest: {
          clientId: "connector",
          device: {
            deviceType: "SDK",
            deviceIdentifier: crypto.randomUUID(),
            deviceName: "Official SDK login probe",
          },
        },
      })
      .catch((error: unknown) => {
        const duplicate = /duplicate field.*AccountKeys/i.test(String(error));
        throw new Error(
          duplicate
            ? "Official SDK rejected duplicate AccountKeys aliases"
            : "Official SDK password login failed",
        );
      });
    const authenticated = result.Authenticated;
    assert(
      authenticated?.accessToken,
      "Official SDK did not receive an access token",
    );
    assert(
      authenticated.wrappedAccountCryptoState?.[format],
      `Official SDK did not parse ${format} account keys`,
    );
    await api("/api/sync", {
      headers: { authorization: `Bearer ${authenticated.accessToken}` },
    });
    console.log(`[bw v2] Official SDK authenticated and parsed ${format} keys`);
  } finally {
    login.free();
    auth.free();
    sdk.free();
    settings.free();
  }
}

try {
  const version = await bw("legacy", ["--version"]);
  console.log(`[bw v2] Preparing a V1 account with CLI ${version}`);
  const legacy = await login("legacy");
  const notes = "Retain this encrypted note through V2 upgrade";
  const folderName = "V2 migration folder";
  const folder = JSON.parse(
    await bw(
      "legacy",
      ["create", "folder", encode({ name: folderName })],
      legacy,
    ),
  );
  const item = JSON.parse(
    await bw(
      "legacy",
      [
        "create",
        "item",
        encode({
          type: 2,
          name: "V2 upgrade test",
          notes,
          secureNote: { type: 0 },
        }),
      ],
      legacy,
    ),
  );
  assert(item.id, "CLI must create a V1 item");
  const sharedNotes = "Keep the same shared ciphertext through account upgrade";
  let sharedItemId: string | undefined;
  if (organizationId && memberEmail) {
    await bw("legacy", ["sync"], legacy);
    const collections = JSON.parse(
      await bw(
        "legacy",
        ["list", "collections", "--organizationid", organizationId],
        legacy,
      ),
    ) as { id: string; name: string }[];
    const sharedCollection = collections.find(
      ({ name }) => name === "Initial collection",
    );
    assert(
      sharedCollection,
      "The V1 owner must see the initial organization collection",
    );
    const shared = JSON.parse(
      await bw(
        "legacy",
        [
          "create",
          "item",
          encode({
            type: 2,
            name: "Organization upgrade test",
            notes: sharedNotes,
            secureNote: { type: 0 },
          }),
        ],
        legacy,
      ),
    ) as { id: string };
    await bw(
      "legacy",
      ["move", shared.id, organizationId, encode([sharedCollection.id])],
      legacy,
    );
    sharedItemId = shared.id;
  }
  const key = await deriveMasterKey(password, email, 600_000);
  const masterPasswordHash = await deriveMasterPasswordHash(key, password);
  const before = await token({
    grant_type: "password",
    username: email,
    password: masterPasswordHash,
  });
  const headers = { authorization: `Bearer ${before.access_token}` };
  let previous = await api("/api/sync", { headers });
  if (process.argv.includes("--repair-v1-key-pair")) {
    console.log(
      "[bw v2] Repairing a mismatched V1 key pair with the official SDK",
    );
    await withAccountSdk(
      fixture,
      before.access_token,
      {},
      previous,
      async (sdk) => {
        const management = sdk.user_crypto_management();
        try {
          assert.equal(
            await management.regenerate_public_key_encryption_key_pair_if_needed(),
            true,
          );
          assert.equal(
            await management.regenerate_public_key_encryption_key_pair_if_needed(),
            false,
          );
        } finally {
          management.free();
        }
      },
    );
    const repaired = await api("/api/sync", { headers });
    assert.notEqual(repaired.profile.publicKey, previous.profile.publicKey);
    assert.notEqual(repaired.profile.privateKey, previous.profile.privateKey);
    assert.equal(repaired.profile.key, previous.profile.key);
    previous = repaired;
  }
  await verifySdkPasswordLogin("V1");
  const publicKeysPath = `/api/users/${previous.profile.id}/keys`;
  assert.deepEqual(await api(publicKeysPath, { headers }), {
    object: "publicKeys",
    publicKey: previous.profile.publicKey,
    signedPublicKey: null,
    verifyingKey: null,
  });
  assert(!previous.userDecryption.v2UpgradeToken);
  assert(
    previous.ciphers.some((cipher: { id: string }) => cipher.id === item.id),
  );
  await api("/api/admin/v2-upgrade", {
    method: "PUT",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify({ enabled: true, masterPasswordHash }),
  });

  const config = await api("/api/config");
  assert.equal(config.featureStates["force-upgrade-v2-encryption"], true);
  console.log("[bw v2] Rotating the account with Bitwarden's official SDK");
  // The CLI can unlock upgraded accounts, but intentionally skips automatic V2 migration.
  const after = await withAccountSdk(
    fixture,
    before.access_token,
    config.featureStates,
    previous,
    async (observer) => {
      await withAccountSdk(
        fixture,
        before.access_token,
        config.featureStates,
        previous,
        async (rotating) => {
          const management = rotating.user_crypto_management();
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
      const synced = await api("/api/sync", { headers });
      const keys = synced.profile.accountKeys;
      const unlock = synced.userDecryption.masterPasswordUnlock;
      const upgrade = synced.userDecryption.v2UpgradeToken;
      assert(
        upgrade,
        "The original access token must receive the V2 upgrade token",
      );
      const cryptoSync = observer.crypto_sync_handler();
      const vault = observer.vault();
      const folders = vault.folders();
      try {
        await cryptoSync.on_sync({
          accountCryptographicState: {
            V2: {
              private_key: keys.publicKeyEncryptionKeyPair.wrappedPrivateKey,
              signed_public_key:
                keys.publicKeyEncryptionKeyPair.signedPublicKey,
              signing_key: keys.signatureKeyPair.wrappedSigningKey,
              security_state: keys.securityState.securityState,
            },
          },
          userDecryption: {
            userKeyId: synced.userDecryption.userKeyId,
            masterPasswordUnlock: {
              ...unlock,
              kdf: { pBKDF2: { iterations: unlock.kdf.iterations } },
            },
            v2UpgradeToken: {
              wrapped_user_key_1: upgrade.wrappedUserKey1,
              wrapped_user_key_2: upgrade.wrappedUserKey2,
            },
          },
        });
        const encryptedFolder = synced.folders.find(
          (row: { id: string }) => row.id === folder.id,
        );
        assert.equal(folders.decrypt(encryptedFolder).name, folderName);
      } finally {
        folders.free();
        vault.free();
        cryptoSync.free();
      }
      return synced;
    },
  );
  assert(
    after.userDecryption.v2UpgradeToken?.wrappedUserKey1?.startsWith("7."),
  );
  assert(
    after.userDecryption.v2UpgradeToken?.wrappedUserKey2?.startsWith("2."),
  );
  const { publicKeyEncryptionKeyPair, signatureKeyPair } =
    after.profile.accountKeys;
  await verifySdkPasswordLogin("V2");
  assert(publicKeyEncryptionKeyPair.signedPublicKey);
  assert(signatureKeyPair.verifyingKey);
  assert.deepEqual(await api(publicKeysPath, { headers }), {
    object: "publicKeys",
    publicKey: publicKeyEncryptionKeyPair.publicKey,
    signedPublicKey: publicKeyEncryptionKeyPair.signedPublicKey,
    verifyingKey: signatureKeyPair.verifyingKey,
  });
  const cipher = after.ciphers.find(
    (row: { id: string }) => row.id === item.id,
  );
  assert(
    cipher?.key?.startsWith("7."),
    "Sync must contain the new wrapped item key",
  );
  const refresh = await token({
    grant_type: "refresh_token",
    refresh_token: before.refresh_token,
  });
  assert(
    refresh.access_token,
    "A refresh token from before the upgrade must still work",
  );

  const webKey = await unlockPasswordWrappedVaultKey(after.profile.key, key);
  assert(webKey.algorithm !== "legacy");
  const write = (path: string, payload: object) =>
    api(path, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
  const webFolderName = "Folder encrypted by the Edgewarden web vault";
  await write("/api/folders", {
    name: await encryptV2VaultText(webFolderName, webKey),
  });
  const webNotes = "Test V2 ciphertext produced by the Edgewarden web vault";
  const sealed = await sealVaultItem(
    {
      name: "Edgewarden Web V2 note",
      notes: webNotes,
      typeData: { type: "secureNote", secureNoteType: 0 },
    },
    webKey,
  );
  const written = await write("/api/ciphers", {
    ...sealed,
    type: 2,
    encryptedByKeyId: vaultCoseKeyId(webKey),
  });

  const upgraded = await login("upgraded");
  if (sharedItemId && memberEmail) {
    const originalShared = previous.ciphers.find(
      ({ id }: { id: string }) => id === sharedItemId,
    );
    const migratedShared = after.ciphers.find(
      ({ id }: { id: string }) => id === sharedItemId,
    );
    assert(
      originalShared &&
        migratedShared &&
        originalShared.key === migratedShared.key,
      "Account key rotation must preserve the organization item's wrapped key",
    );
    const upgradedShared = JSON.parse(
      await bw("upgraded", ["get", "item", sharedItemId], upgraded),
    );
    assert.equal(
      upgradedShared.notes,
      sharedNotes,
      "The upgraded owner must decrypt the shared item",
    );

    const editedSharedNotes = "Shared note edited by the upgraded owner";
    await bw(
      "upgraded",
      [
        "edit",
        "item",
        sharedItemId,
        encode({
          ...upgradedShared,
          notes: editedSharedNotes,
        }),
      ],
      upgraded,
    );
    const memberSession = await login("organization-member", memberEmail);
    await bw("organization-member", ["sync"], memberSession);
    const fromMember = JSON.parse(
      await bw(
        "organization-member",
        ["get", "item", sharedItemId],
        memberSession,
      ),
    );
    assert.equal(
      fromMember.notes,
      editedSharedNotes,
      "A V1 organization member must decrypt the upgraded owner's edit",
    );
    console.log(
      "[bw v2] Verified organization sharing before and after account-key rotation",
    );
  }
  const webItem = JSON.parse(
    await bw("upgraded", ["get", "item", written.id], upgraded),
  );
  assert.equal(webItem.notes, webNotes);
  const webFolders = JSON.parse(
    await bw("upgraded", ["list", "folders"], upgraded),
  );
  assert(
    webFolders.some(
      (folder: { name: string }) => folder.name === webFolderName,
    ),
  );
  const decoded = JSON.parse(
    await bw("upgraded", ["get", "item", item.id], upgraded),
  );
  assert.equal(
    decoded.notes,
    notes,
    "The upgraded CLI must decrypt the original item",
  );
  const updatedNotes = `${notes} (edited)`;
  await bw(
    "upgraded",
    ["edit", "item", item.id, encode({ ...decoded, notes: updatedNotes })],
    upgraded,
  );
  await bw("legacy", ["sync"], legacy);
  await bw("legacy", ["lock"], legacy);
  const reopened = await bw("legacy", [
    "unlock",
    "--passwordenv",
    "BW_PASSWORD",
    "--raw",
  ]);
  await bw("legacy", ["sync"], reopened);
  const originalSession = JSON.parse(
    await bw("legacy", ["get", "item", item.id], reopened),
  );
  assert.equal(
    originalSession.notes,
    updatedNotes,
    "The original CLI profile must reopen and sync with the upgraded account",
  );
  console.log(
    "[bw v2] Verified rotation, session refresh, decryption, and write/sync across both profiles",
  );
  if (process.argv.includes("--argon2-kdf")) {
    console.log(
      "[bw v2] Changing the V2 account to Argon2id with the official SDK",
    );
    const argon2id = { iterations: 3, memory: 64, parallelism: 4 };
    const previousSync = await api("/api/sync", { headers });
    await withAccountSdk(
      fixture,
      before.access_token,
      config.featureStates,
      previousSync,
      async (sdk) => {
        const management = sdk.user_crypto_management();
        try {
          await management.change_kdf(password, { argon2id });
        } finally {
          management.free();
        }
      },
    );
    assert.equal(
      (await fetch(new URL("/api/sync", server), { headers })).status,
      401,
    );
    assert.equal(
      (
        await fetch(new URL("/identity/connect/token", server), {
          method: "POST",
          body: new URLSearchParams({
            grant_type: "refresh_token",
            refresh_token: refresh.refresh_token,
          }),
        })
      ).status,
      400,
      "KDF change must revoke the previous refresh token",
    );
    const kdf = { kdfType: 1, ...argon2id };
    for (const path of [
      "/identity/accounts/prelogin",
      "/identity/accounts/prelogin/password",
    ]) {
      const config = await api(path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email }),
      });
      assert.deepEqual(config.kdfSettings, kdf);
      assert.equal(config.kdf, 1);
      assert.equal(config.salt, email);
    }
    const argonMasterKey = await deriveMasterKey(password, email, {
      kdf: 1,
      kdfIterations: argon2id.iterations,
      kdfMemory: argon2id.memory,
      kdfParallelism: argon2id.parallelism,
    });
    const argonToken = await token({
      grant_type: "password",
      username: email,
      password: await deriveMasterPasswordHash(argonMasterKey, password),
    });
    const argonSync = await api("/api/sync", {
      headers: { authorization: `Bearer ${argonToken.access_token}` },
    });
    assert.equal(
      argonSync.userDecryption.userKeyId,
      previousSync.userDecryption.userKeyId,
    );
    assert.notEqual(argonSync.profile.key, previousSync.profile.key);
    const argonWebKey = await unlockPasswordWrappedVaultKey(
      argonSync.profile.key,
      argonMasterKey,
    );
    assert(argonWebKey.algorithm !== "legacy");
    assert.deepEqual(argonWebKey.bytes, webKey.bytes);
    const argonSession = await login("argon2");
    await bw("argon2", ["sync"], argonSession);
    const argonItem = JSON.parse(
      await bw("argon2", ["get", "item", item.id], argonSession),
    );
    assert.equal(argonItem.notes, updatedNotes);
    console.log(
      "[bw v2] Verified Argon2id re-login, vault-key preservation, and session revocation",
    );
  }
} finally {
  await rm(workspace, { force: true, recursive: true });
}
