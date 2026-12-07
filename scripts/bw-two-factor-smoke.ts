import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { calcTotpNow } from "../apps/web/src/lib/services/totp.ts";

const execFileAsync = promisify(execFile);

export async function verifyTwoFactor(
  server: string,
  email: string,
  password: string,
  masterPasswordHash: string,
  recoverDuringLogin: boolean,
) {
  const profile = await mkdtemp(join(tmpdir(), "edgewarden-bw-two-factor-"));
  let session = "";
  async function bw(args: string[], failureExpected = false) {
    let stdout: string;
    try {
      ({ stdout } = await execFileAsync("bw", args, {
        env: {
          ...process.env,
          BITWARDENCLI_APPDATA_DIR: profile,
          BW_COMPAT_TWO_FACTOR_PASSWORD: password,
          BW_NOINTERACTION: "true",
          BW_SESSION: session,
        },
        timeout: 60_000,
      }));
    } catch (error) {
      if (typeof (error as { code?: unknown }).code !== "number")
        throw new Error(`CLI ${args[0]} did not finish normally`);
      if (!failureExpected) throw new Error(`CLI ${args[0]} failed`);
      return "";
    }
    assert(!failureExpected, "CLI accepted password alone with TOTP enabled");
    return stdout.trim();
  }

  const login = [
    "login",
    email,
    "--passwordenv",
    "BW_COMPAT_TWO_FACTOR_PASSWORD",
    "--raw",
  ];
  const verification = { masterPasswordHash };
  function jsonRequest(
    path: string,
    method: string,
    body: object,
    token?: string,
  ) {
    return fetch(`${server}${path}`, {
      method,
      headers: {
        "content-type": "application/json",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
    });
  }
  const device = crypto.randomUUID();
  let socket: WebSocket | undefined;
  function tokenRequest(fields: Record<string, string> = {}) {
    return fetch(`${server}/identity/connect/token`, {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "password",
        username: email,
        password: masterPasswordHash,
        client_id: "cli",
        scope: "api offline_access",
        deviceIdentifier: device,
        deviceName: "Two-step login compatibility fixture",
        deviceType: "14",
        ...fields,
      }),
    });
  }

  try {
    await bw(["config", "server", server]);
    const initial = await tokenRequest();
    assert.equal(initial.status, 200, "Baseline login failed");
    const { access_token: initialToken } = await initial.json();
    const setup = await jsonRequest(
      "/api/two-factor/get-authenticator",
      "POST",
      verification,
      initialToken,
    );
    assert.equal(setup.status, 200, "Authenticator setup failed");
    const {
      authenticator: { key },
      userVerificationToken,
    } = await setup.json();
    const code = async () => {
      const totp = await calcTotpNow(key);
      assert(totp, "Authenticator secret could not generate a code");
      return totp.code;
    };
    const enable = await jsonRequest(
      "/api/two-factor/authenticator",
      "PUT",
      {
        key,
        token: await code(),
        userVerificationToken,
      },
      initialToken,
    );
    assert.equal(enable.status, 200, "Authenticator enable failed");
    const { recoveryCode } = await enable.json();
    assert(
      typeof recoveryCode === "string" && recoveryCode.length >= 8,
      "Recovery code missing",
    );

    await bw(login, true);
    session = await bw([...login, "--method", "0", "--code", await code()]);
    assert(session, "TOTP CLI login returned no session");
    await bw(["sync"]);
    assert(
      Array.isArray(JSON.parse(await bw(["list", "folders"]))),
      "TOTP session could not unlock the vault",
    );

    const remembered = await tokenRequest({
      twoFactorProvider: "0",
      twoFactorToken: await code(),
      twoFactorRemember: "1",
    });
    assert.equal(
      remembered.status,
      200,
      "Could not establish remembered device",
    );
    const { TwoFactorToken: rememberedToken } = await remembered.json();
    assert(
      typeof rememberedToken === "string" && rememberedToken.length > 0,
      "Device remember token missing",
    );
    const rememberedLogin = await tokenRequest({
      twoFactorProvider: "5",
      twoFactorToken: rememberedToken,
    });
    assert.equal(
      rememberedLogin.status,
      200,
      "Remembered device could not sign in",
    );
    const { access_token: activeToken } = await rememberedLogin.json();
    const sync = () =>
      fetch(`${server}/api/sync`, {
        headers: { authorization: `Bearer ${activeToken}` },
      });
    assert.equal(
      (await sync()).status,
      200,
      "Session was already revoked before recovery",
    );

    const hubUrl = new URL("/notifications/hub", server);
    hubUrl.protocol = "wss:";
    hubUrl.searchParams.set("access_token", activeToken);
    const hub = new WebSocket(hubUrl);
    hub.binaryType = "arraybuffer";
    socket = hub;
    const ready = Promise.withResolvers<void>();
    const closed = Promise.withResolvers<void>();
    let receivedLogout = false;
    hub.addEventListener("open", () =>
      hub.send('{"protocol":"json","version":1}\u001e'),
    );
    hub.addEventListener("error", () =>
      ready.reject(new Error("Could not open the notification hub")),
    );
    hub.addEventListener("close", () => closed.resolve());
    hub.addEventListener("message", ({ data }) => {
      const text =
        data instanceof ArrayBuffer ? new TextDecoder().decode(data) : data;
      if (typeof text !== "string") return;
      for (const message of text.split("\u001e").filter(Boolean)) {
        if (message === "{}") ready.resolve();
        const frame = JSON.parse(message);
        if (
          frame.target === "ReceiveMessage" &&
          frame.arguments?.[0]?.Type === 11
        )
          receivedLogout = true;
      }
    });
    async function withinFiveSeconds(promise: Promise<void>, message: string) {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          promise,
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error(message)), 5_000);
          }),
        ]);
      } finally {
        clearTimeout(timer);
      }
    }
    await withinFiveSeconds(
      ready.promise,
      "Notification hub handshake timed out",
    );
    const recovery = { ...verification, email, recoveryCode };
    if (recoverDuringLogin) {
      await bw(["logout"]);
      session = "";
      session = await bw([...login, "--method", "8", "--code", recoveryCode]);
      assert(session, "CLI recovery login returned no session");
      await bw(["sync"]);
    } else {
      assert.equal(
        (await jsonRequest("/identity/accounts/recover-2fa", "POST", recovery))
          .status,
        204,
      );
    }
    assert.equal(
      (await jsonRequest("/identity/accounts/recover-2fa", "POST", recovery))
        .status,
      400,
      "Recovery code could be reused",
    );
    assert.equal(
      (await sync()).status,
      401,
      "Recovery did not revoke the existing session",
    );
    await withinFiveSeconds(
      closed.promise,
      "Recovery left the notification connection open",
    );
    assert(
      receivedLogout,
      "Recovery closed the connection without a logout notification",
    );
    await bw(["logout"]);
    session = "";
    session = await bw(login);
    assert(session, "CLI could not log in after recovery");
    await bw(["sync"]);
    console.log(
      "[bw two-factor] Verified CLI TOTP, remembered devices, one-time recovery, and session revocation",
    );
  } finally {
    socket?.close();
    await rm(profile, { recursive: true, force: true });
  }
}
