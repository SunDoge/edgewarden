import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import {
  decryptBw,
  deriveMasterKey,
  deriveMasterPasswordHash,
  encryptBw,
  hkdfExpand,
} from "../apps/web/src/lib/services/crypto.ts";

type Approval = { Type: number; Payload: { Id: string; UserId: string } };
type Connection = {
  start(): Promise<void>;
  stop(): Promise<void>;
  readonly state: string;
  on(method: string, callback: (approval: Approval) => void): void;
  off(method: string, callback: (approval: Approval) => void): void;
  onclose(callback: () => void): void;
};

export async function verifyDeviceLogin(
  server: string,
  email: string,
  owner: { masterPasswordHash: string; vaultKey: Uint8Array<ArrayBuffer> },
) {
  assert.equal(
    new URL(server).hostname,
    "127.0.0.1",
    "Expected an isolated local fixture",
  );
  const packages = process.env.BW_SIGNALR_PACKAGES;
  assert(
    packages,
    "Set BW_SIGNALR_PACKAGES to a directory containing the official SignalR packages",
  );
  const require = createRequire(resolve(packages, "package.json"));
  const {
    HubConnectionBuilder,
    HubConnectionState,
    HttpTransportType,
    LogLevel,
  } = require("@microsoft/signalr");
  const {
    MessagePackHubProtocol,
  } = require("@microsoft/signalr-protocol-msgpack");

  const request = (path: string, options?: RequestInit) =>
    fetch(new URL(path, server), {
      ...options,
      signal: AbortSignal.timeout(5_000),
    });
  async function json<T>(path: string, options?: RequestInit): Promise<T> {
    const response = await request(path, options);
    assert(
      response.ok,
      `Local device login request returned HTTP ${response.status}`,
    );
    return response.json() as Promise<T>;
  }
  const tokenRequest = (
    identifier: string,
    secret: string,
    extra: Record<string, string> = {},
  ) => ({
    method: "POST",
    body: new URLSearchParams({
      grant_type: "password",
      username: email,
      password: secret,
      client_id: "browser",
      scope: "api offline_access",
      deviceIdentifier: identifier,
      deviceName: "Device login probe",
      deviceType: "9",
      ...extra,
    }),
  });
  const approver = crypto.randomUUID();
  const requester = crypto.randomUUID();
  const signedIn = await json<{ access_token: string }>(
    "/identity/connect/token",
    tokenRequest(approver, owner.masterPasswordHash),
  );
  const approverHeaders = {
    authorization: `Bearer ${signedIn.access_token}`,
    "content-type": "application/json",
  };
  const requestKeys = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-1",
    },
    false,
    ["encrypt", "decrypt"],
  );
  const accessCode = Buffer.from(
    crypto.getRandomValues(new Uint8Array(16)),
  ).toString("base64url");
  const connections: Connection[] = [];
  const connect = (
    path: string,
    skipNegotiation: boolean,
    accessToken?: string,
  ): Connection => {
    const hub: Connection = new HubConnectionBuilder()
      .withUrl(`${server}/notifications/${path}`, {
        skipNegotiation,
        transport: HttpTransportType.WebSockets,
        ...(accessToken ? { accessTokenFactory: () => accessToken } : {}),
      })
      .withHubProtocol(new MessagePackHubProtocol())
      .configureLogging(LogLevel.None)
      .build();
    connections.push(hub);
    return hub;
  };
  const listen = async (id: string) => {
    const hub = connect(`anonymous-hub?Token=${id}`, true);
    const approval = Promise.withResolvers<Approval>();
    await hub.start();
    // Match the Bitwarden client: install the callback after start resolves.
    hub.on("AuthRequestResponseRecieved", approval.resolve);
    return { approval: approval.promise };
  };
  const receiveType = (hub: Connection, type: number) => {
    const message = Promise.withResolvers<Approval>();
    const receive = (event: Approval) => {
      if (event.Type !== type) return;
      hub.off("ReceiveMessage", receive);
      message.resolve(event);
    };
    hub.on("ReceiveMessage", receive);
    return message.promise;
  };
  async function waitForNotification<T>(result: Promise<T>, label: string) {
    let timeout: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        result,
        new Promise<never>((_, reject) => {
          timeout = setTimeout(
            () => reject(new Error(`SignalR timed out waiting for ${label}`)),
            5_000,
          );
        }),
      ]);
    } finally {
      clearTimeout(timeout);
    }
  }
  const encrypt = async (
    publicKey: CryptoKey,
    bytes: Uint8Array<ArrayBuffer>,
  ) => {
    const encrypted = await crypto.subtle.encrypt("RSA-OAEP", publicKey, bytes);
    return `4.${Buffer.from(encrypted).toString("base64")}`;
  };
  const decrypt = (ciphertext: string) => {
    assert(
      ciphertext.startsWith("4."),
      "Expected a requester-encrypted response",
    );
    return crypto.subtle.decrypt(
      "RSA-OAEP",
      requestKeys.privateKey,
      Buffer.from(ciphertext.slice(2), "base64"),
    );
  };
  try {
    console.log(
      "[bw device] Opening the official SignalR and MessagePack client",
    );
    const approverHub = connect("hub", true, signedIn.access_token);
    await approverHub.start();
    const incomingRequest = receiveType(approverHub, 15);
    const created = await json<{ id: string }>("/api/auth-requests", {
      method: "POST",
      headers: { "content-type": "application/json", "Device-Type": "9" },
      body: JSON.stringify({
        email,
        deviceIdentifier: requester,
        accessCode,
        publicKey: Buffer.from(
          await crypto.subtle.exportKey("spki", requestKeys.publicKey),
        ).toString("base64"),
        type: 0,
      }),
    });
    const prompt = await waitForNotification(
      incomingRequest,
      "the approver's prompt",
    );
    assert.equal(prompt.Payload.Id, created.id);
    const first = await listen(created.id);
    // Wait past the client's default server timeout to exercise keepalives.
    await delay(31_000);
    assert.equal(
      approverHub.state,
      HubConnectionState.Connected,
      "The authenticated hub must survive the idle window",
    );
    const approverView = await json<{ publicKey: string }>(
      `/api/auth-requests/${created.id}`,
      { headers: approverHeaders },
    );
    const publicKey = await crypto.subtle.importKey(
      "spki",
      Buffer.from(approverView.publicKey, "base64"),
      { name: "RSA-OAEP", hash: "SHA-1" },
      false,
      ["encrypt"],
    );
    const approvalResponse = await request(`/api/auth-requests/${created.id}`, {
      method: "PUT",
      headers: approverHeaders,
      body: JSON.stringify({
        requestApproved: true,
        deviceIdentifier: approver,
        key: await encrypt(publicKey, owner.vaultKey),
        masterPasswordHash: await encrypt(
          publicKey,
          new TextEncoder().encode(owner.masterPasswordHash),
        ),
      }),
    });
    assert(
      approvalResponse.ok,
      `Device approval returned HTTP ${approvalResponse.status}`,
    );
    const approval = await waitForNotification(first.approval, "live approval");
    assert.equal(approval.Type, 16);
    assert.equal(approval.Payload.Id, created.id);
    const lateApproval = await waitForNotification(
      (await listen(created.id)).approval,
      "late approval",
    );
    assert.equal(lateApproval.Type, 16);
    assert.equal(lateApproval.Payload.Id, created.id);

    const encodedCode = new URLSearchParams({ code: accessCode });
    const approvalData = await json<{
      key: string;
      masterPasswordHash: string;
    }>(`/api/auth-requests/${created.id}/response?${encodedCode}`);
    assert(
      Buffer.from(await decrypt(approvalData.key)).equals(
        Buffer.from(owner.vaultKey),
      ),
      "The requesting device must recover the vault key",
    );
    assert(
      new TextDecoder().decode(
        await decrypt(approvalData.masterPasswordHash),
      ) === owner.masterPasswordHash,
      "The requesting device must recover the matching authentication hash",
    );
    const login = tokenRequest(requester, accessCode, {
      authRequest: created.id,
    });
    const signedInRequester = await json<{ access_token: string }>(
      "/identity/connect/token",
      login,
    );
    const vault = await json<{ profile: { id: string; email: string } }>(
      "/api/sync",
      {
        headers: { authorization: `Bearer ${signedInRequester.access_token}` },
      },
    );
    assert.equal(vault.profile.email, email);
    assert.equal(vault.profile.id, approval.Payload.UserId);
    const replay = await request("/identity/connect/token", login);
    assert.equal(replay.status, 400);

    const trustDevice = async (identifier: string, accessToken: string) => {
      const keys = await crypto.subtle.generateKey(
        {
          name: "RSA-OAEP",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-1",
        },
        true,
        ["encrypt", "decrypt"],
      );
      const deviceKey = crypto.getRandomValues(new Uint8Array(64));
      const publicKey = new Uint8Array(
        await crypto.subtle.exportKey("spki", keys.publicKey),
      );
      const headers = {
        authorization: `Bearer ${accessToken}`,
        "content-type": "application/json",
      };
      await json(`/api/devices/${identifier}/keys`, {
        method: "PUT",
        headers,
        body: JSON.stringify({
          encryptedUserKey: await encrypt(keys.publicKey, owner.vaultKey),
          encryptedPublicKey: await encryptBw(
            publicKey,
            owner.vaultKey.slice(0, 32),
            owner.vaultKey.slice(32),
          ),
          encryptedPrivateKey: await encryptBw(
            new Uint8Array(
              await crypto.subtle.exportKey("pkcs8", keys.privateKey),
            ),
            deviceKey.slice(0, 32),
            deviceKey.slice(32),
          ),
        }),
      });
      const retrieve = () =>
        json<{
          encryptedUserKey: string | null;
          encryptedPublicKey: string | null;
          object: string;
        }>(`/api/devices/${identifier}/retrieve-keys`, {
          method: "POST",
          headers,
        });
      return { keys, publicKey, retrieve };
    };
    const currentTrust = await trustDevice(approver, signedIn.access_token);
    const otherTrust = await trustDevice(
      requester,
      signedInRequester.access_token,
    );
    const oldDevice = await currentTrust.retrieve();
    assert.equal(oldDevice.object, "protectedDevice");
    assert.ok(oldDevice.encryptedPublicKey);
    assert.deepEqual(
      await decryptBw(
        oldDevice.encryptedPublicKey,
        owner.vaultKey.slice(0, 32),
        owner.vaultKey.slice(32),
      ),
      currentTrust.publicKey,
    );

    const newVaultKey = crypto.getRandomValues(new Uint8Array(64));
    const trustUpdate = await request("/api/devices/update-trust", {
      method: "POST",
      headers: { ...approverHeaders, "Device-Identifier": approver },
      body: JSON.stringify({
        masterPasswordHash: owner.masterPasswordHash,
        currentDevice: {
          encryptedUserKey: await encrypt(
            currentTrust.keys.publicKey,
            newVaultKey,
          ),
          encryptedPublicKey: await encryptBw(
            currentTrust.publicKey,
            newVaultKey.slice(0, 32),
            newVaultKey.slice(32),
          ),
        },
        otherDevices: null,
      }),
    });
    assert.equal(trustUpdate.status, 204, await trustUpdate.text());
    const updatedDevice = await currentTrust.retrieve();
    assert.ok(updatedDevice.encryptedUserKey?.startsWith("4."));
    assert.ok(updatedDevice.encryptedPublicKey);
    assert.deepEqual(
      new Uint8Array(
        await crypto.subtle.decrypt(
          "RSA-OAEP",
          currentTrust.keys.privateKey,
          Buffer.from(updatedDevice.encryptedUserKey.slice(2), "base64"),
        ),
      ),
      newVaultKey,
    );
    assert.deepEqual(
      await decryptBw(
        updatedDevice.encryptedPublicKey,
        newVaultKey.slice(0, 32),
        newVaultKey.slice(32),
      ),
      currentTrust.publicKey,
    );
    const untrusted = await otherTrust.retrieve();
    assert.equal(untrusted.encryptedUserKey, null);
    assert.equal(untrusted.encryptedPublicKey, null);
    console.log("[bw device] Verified trusted-device key rotation over HTTP");

    const requesterHub = connect("hub", false, signedInRequester.access_token);
    await requesterHub.start();
    const logout = receiveType(requesterHub, 11);
    const closed = Promise.withResolvers<void>();
    requesterHub.onclose(() => closed.resolve());
    const { data: devices } = await json<{
      data: { id: string; identifier: string }[];
    }>("/api/devices", { headers: approverHeaders });
    const requestingDevice = devices.find(
      ({ identifier }) => identifier === requester,
    );
    assert(
      requestingDevice,
      "The approved login must register the requesting device",
    );
    const removed = await request(
      `/api/devices/${requestingDevice.id}/deactivate`,
      { method: "POST", headers: approverHeaders },
    );
    assert(removed.ok, `Device revocation returned HTTP ${removed.status}`);
    const revoked = await waitForNotification(
      logout,
      "the removed device's logout",
    );
    assert.equal(revoked.Payload.UserId, vault.profile.id);
    await waitForNotification(
      closed.promise,
      "the removed device's socket to close",
    );
    assert.equal(
      (
        await request("/api/sync", {
          headers: {
            authorization: `Bearer ${signedInRequester.access_token}`,
          },
        })
      ).status,
      401,
    );
    const settings = receiveType(approverHub, 10);
    const avatar = await request("/api/accounts/avatar", {
      method: "PUT",
      headers: approverHeaders,
      body: JSON.stringify({ avatarColor: "#0B0C0D" }),
    });
    assert(avatar.ok, `Avatar update returned HTTP ${avatar.status}`);
    await waitForNotification(
      settings,
      "the retained device's settings update",
    );
    assert.equal(approverHub.state, HubConnectionState.Connected);

    const secondSession = await json<{
      access_token: string;
      refresh_token: string;
    }>(
      "/identity/connect/token",
      tokenRequest(requester, owner.masterPasswordHash),
    );
    const otherHub = connect("hub", true, secondSession.access_token);
    await otherHub.start();
    const passwordChangeLogouts = [approverHub, otherHub].map((hub) => {
      const socketClosed = Promise.withResolvers<void>();
      hub.onclose(() => socketClosed.resolve());
      return {
        notification: receiveType(hub, 11),
        closed: socketClosed.promise,
      };
    });
    const password = `Local-password-change-${crypto.randomUUID()}`;
    const masterKey = await deriveMasterKey(password, email, 600_000);
    const newHash = await deriveMasterPasswordHash(masterKey, password);
    const wrappedKey = await encryptBw(
      owner.vaultKey,
      await hkdfExpand(new Uint8Array(masterKey), "enc", 32),
      await hkdfExpand(new Uint8Array(masterKey), "mac", 32),
    );
    const kdf = { kdfType: 0, iterations: 600_000 };
    const changed = await request("/api/accounts/password", {
      method: "POST",
      headers: approverHeaders,
      body: JSON.stringify({
        masterPasswordHash: owner.masterPasswordHash,
        authenticationData: {
          kdf,
          salt: email,
          masterPasswordAuthenticationHash: newHash,
        },
        unlockData: { kdf, salt: email, masterKeyWrappedUserKey: wrappedKey },
      }),
    });
    assert(changed.ok, `Password change returned HTTP ${changed.status}`);
    for (const { notification, closed } of passwordChangeLogouts) {
      const event = await waitForNotification(
        notification,
        "logout after the password change",
      );
      assert.equal(event.Payload.UserId, vault.profile.id);
      await waitForNotification(
        closed,
        "the revoked socket to close after the password change",
      );
    }
    const oldRefresh = await request("/identity/connect/token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: secondSession.refresh_token,
      }),
    });
    assert.equal(oldRefresh.status, 400);
    const newSession = await json<{ access_token: string }>(
      "/identity/connect/token",
      tokenRequest(approver, newHash),
    );
    const unlocked = await json<{ profile: { key: string } }>("/api/sync", {
      headers: { authorization: `Bearer ${newSession.access_token}` },
    });
    assert(
      unlocked.profile.key === wrappedKey,
      "The new session must receive the rewrapped vault key",
    );
    console.log(
      "[bw device] Verified both hubs, live and late approval, encrypted key transfer, single-use login, isolated device revocation, and password-change logout",
    );
  } finally {
    await Promise.allSettled(connections.map((hub) => hub.stop()));
  }
}
