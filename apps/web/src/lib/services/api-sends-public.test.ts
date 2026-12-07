import { afterEach, describe, expect, it, vi } from "vitest";
import {
  accessSendPublicApi,
  requestSendFileDownloadApi,
  SendEmailChallenge,
  SendPasswordChallenge,
} from "./api-sends";
import { buildSendShareUrl, parseSendShareFragment } from "./send-link";

const publicSend = {
  id: "send-id",
  type: 0,
  name: "encrypted-name",
  text: { text: "encrypted-text" },
  file: null,
  expirationDate: null,
  deletionDate: null,
  creatorIdentifier: null,
  object: "send-access",
};

afterEach(() => vi.unstubAllGlobals());

describe("current Send access protocol", () => {
  it("exchanges the access id and password hash for a scoped token", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        Response.json({ access_token: "send-token", token_type: "Bearer" }),
      )
      .mockResolvedValueOnce(Response.json(publicSend));
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      accessSendPublicApi("access-id", { passwordHash: "password-hash" }),
    ).resolves.toEqual({ send: publicSend, accessToken: "send-token" });

    const tokenRequest = fetchMock.mock.calls[0];
    expect(tokenRequest[0]).toBe("/identity/connect/token");
    const tokenInit = tokenRequest[1] as RequestInit;
    expect(tokenInit.method).toBe("POST");
    expect(Object.fromEntries(tokenInit.body as URLSearchParams)).toMatchObject(
      {
        grant_type: "send_access",
        client_id: "send",
        scope: "api.send.access",
        send_id: "access-id",
        password_hash_b64: "password-hash",
      },
    );
    expect(fetchMock.mock.calls[1]).toEqual([
      "/api/sends/access",
      {
        method: "POST",
        headers: { authorization: "Bearer send-token" },
      },
    ]);
  });

  it.each(["password_hash_b64_required", "password_hash_b64_invalid"])(
    "maps %s to the public page password state",
    async (code) => {
      vi.stubGlobal(
        "fetch",
        vi.fn<typeof fetch>().mockResolvedValue(
          Response.json(
            {
              error: "invalid_grant",
              error_description: "Password required.",
              send_access_error_type: code,
            },
            { status: 400 },
          ),
        ),
      );

      await expect(accessSendPublicApi("access-id")).rejects.toBeInstanceOf(
        SendPasswordChallenge,
      );
    },
  );

  it("reports an expired or unavailable Send without a password challenge", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn<typeof fetch>()
        .mockResolvedValue(
          Response.json(
            { send_access_error_type: "send_id_invalid" },
            { status: 400 },
          ),
        ),
    );
    await expect(accessSendPublicApi("access-id")).rejects.toMatchObject({
      name: "ApiError",
      status: 400,
    });
  });

  it("completes the email and OTP exchange without sending the Send key", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        Response.json(
          { send_access_error_type: "email_required" },
          { status: 400 },
        ),
      )
      .mockResolvedValueOnce(
        Response.json(
          { send_access_error_type: "email_and_otp_required" },
          { status: 400 },
        ),
      )
      .mockResolvedValueOnce(Response.json({ access_token: "send-token" }))
      .mockResolvedValueOnce(Response.json(publicSend));
    vi.stubGlobal("fetch", fetchMock);
    await expect(accessSendPublicApi("access-id")).rejects.toMatchObject({
      name: SendEmailChallenge.name,
      requiresCode: false,
    });
    const email = "reader@example.com";
    await expect(
      accessSendPublicApi("access-id", { email }),
    ).rejects.toMatchObject({
      name: SendEmailChallenge.name,
      requiresCode: true,
    });
    await expect(
      accessSendPublicApi("access-id", { email, otp: "010023" }),
    ).resolves.toMatchObject({
      accessToken: "send-token",
    });
    expect(
      Object.fromEntries(fetchMock.mock.calls[2][1]?.body as URLSearchParams),
    ).toEqual({
      grant_type: "send_access",
      client_id: "send",
      scope: "api.send.access",
      send_id: "access-id",
      email,
      otp: "010023",
    });
  });

  it("generates an official Send URL with the ID and key only in the fragment", () => {
    const url = new URL(
      buildSendShareUrl("https://vault.example.test", "access-id", "share_key"),
    );
    expect(url.pathname).toBe("/");
    expect(url.hash).toBe("#/send/access-id/share_key");
    expect(parseSendShareFragment(url.hash)).toEqual({
      accessId: "access-id",
      shareKey: "share_key",
    });
    expect(parseSendShareFragment("#settings")).toBeNull();
    expect(parseSendShareFragment("#/send/../secret")).toEqual({
      accessId: "",
      shareKey: "",
    });
  });

  it("requests file tickets with the scoped Send token", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValue(Response.json({ url: "/signed-download" }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      requestSendFileDownloadApi("send-token", "file-id"),
    ).resolves.toEqual({ url: "/signed-download" });
    expect(fetchMock).toHaveBeenCalledWith("/api/sends/access/file/file-id", {
      method: "POST",
      headers: { authorization: "Bearer send-token" },
    });
  });
});
