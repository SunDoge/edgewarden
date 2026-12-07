import { describe, expect, it, vi } from "vitest";
import type { WorkerBindings } from "../worker-bindings";
import {
  getPushRelayStatus,
  publishPushAuthRequest,
  publishPushAuthRequestResponse,
  publishPushLogout,
  publishPushOrganizationKeys,
  publishPushVaultChange,
  publishUserVaultPushes,
  registerPushDevice,
  unregisterPushDevice,
} from "./push-relay";

function bindings(values: Partial<WorkerBindings> = {}): WorkerBindings {
  return values as WorkerBindings;
}

const workerRelayBindings = bindings({
  PUSH_INSTALLATION_ID: "id",
  PUSH_INSTALLATION_KEY: "key",
  PUSH_REGION: "US",
});

function relayCache() {
  const responses = new Map<string, Response>();
  const url = (request: RequestInfo | URL) =>
    request instanceof Request ? request.url : String(request);
  return {
    async match(request) {
      return responses.get(url(request))?.clone();
    },
    async put(request, response) {
      responses.set(url(request), response.clone());
    },
    async delete(request) {
      return responses.delete(url(request));
    },
  } satisfies Cache;
}

describe("Bitwarden push relay", () => {
  it("authenticates with the new installation key even while the prior token is cached", async () => {
    const cache = relayCache();
    const issuedKeys: string[] = [];
    const sentTokens: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      if (String(input).endsWith("/connect/token")) {
        const key = new URLSearchParams(String(init?.body)).get(
          "client_secret",
        );
        issuedKeys.push(key ?? "");
        return Response.json({ access_token: `token-${key}`, expires_in: 600 });
      }
      sentTokens.push(new Headers(init?.headers).get("authorization") ?? "");
      return new Response(null, { status: 200 });
    });
    const send = (key: string) =>
      publishPushLogout(
        { ...workerRelayBindings, PUSH_INSTALLATION_KEY: key },
        "user-id",
        null,
        { fetcher, cache },
      );

    for (const key of ["old", "old", "replacement", "replacement"])
      await expect(send(key)).resolves.toBe(true);
    expect(issuedKeys).toEqual(["old", "replacement"]);
    expect(sentTokens).toEqual([
      "Bearer token-old",
      "Bearer token-old",
      "Bearer token-replacement",
      "Bearer token-replacement",
    ]);
  });

  it("refreshes a rejected cached token once for a batch of push recipients", async () => {
    const cache = relayCache();
    let tokenRequests = 0;
    const delivered: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      if (String(input).endsWith("/connect/token")) {
        return Response.json({
          access_token: `token-${++tokenRequests}`,
          expires_in: 600,
        });
      }
      if (new Headers(init?.headers).get("authorization") === "Bearer token-1")
        return new Response(null, { status: 401 });
      delivered.push(JSON.parse(String(init?.body)).userId);
      return new Response(null, { status: 200 });
    });
    await expect(
      publishPushLogout(workerRelayBindings, "user-id", null, {
        cache,
        fetcher,
      }),
    ).rejects.toThrow("Push relay returned 401");
    expect(tokenRequests).toBe(1);
    await publishUserVaultPushes(
      workerRelayBindings,
      ["first-recipient", "second-recipient"].map((userId) => ({
        userId,
        deviceIdentifier: null,
        revisionDate: 1234,
      })),
      { cache, fetcher },
    );
    expect(tokenRequests).toBe(2);
    expect(delivered.sort()).toEqual(["first-recipient", "second-recipient"]);
  });

  it("does not cache a short-lived token beyond its refresh window", async () => {
    const cache = relayCache();
    const put = vi.spyOn(cache, "put");
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        Response.json({ access_token: "token", expires_in: 10 }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 200 }));
    await publishPushLogout(workerRelayBindings, "user-id", null, {
      cache,
      fetcher,
    });
    expect(put.mock.calls[0]?.[1].headers.get("cache-control")).toBe(
      "max-age=5",
    );
  });

  it.each([undefined, 1] as const)(
    "forwards logout reason %s with the originating device excluded",
    async (reason) => {
      const fetcher = vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(
          Response.json({ access_token: "token", expires_in: 600 }),
        )
        .mockResolvedValueOnce(new Response(null, { status: 200 }));
      await expect(
        publishPushLogout(workerRelayBindings, "user-id", "origin-device", {
          fetcher,
          cache: null,
          reason,
        }),
      ).resolves.toBe(true);
      expect(
        JSON.parse(String(fetcher.mock.calls[1]?.[1]?.body)),
      ).toMatchObject({
        userId: "user-id",
        organizationId: null,
        identifier: "origin-device",
        type: 11,
        payload: { userId: "user-id", reason: reason ?? null },
      });
    },
  );
  it("notifies a removed member directly with SyncOrgKeys", async () => {
    const bodies: unknown[] = [];
    const fetcher = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        if (String(input).endsWith("/connect/token"))
          return Response.json({ access_token: "token", expires_in: 600 });
        bodies.push(JSON.parse(String(init?.body)));
        return new Response(null, { status: 200 });
      },
    ) as typeof fetch;
    await publishPushOrganizationKeys(workerRelayBindings, "removed-user", {
      fetcher,
      cache: null,
    });
    expect(bodies).toEqual([
      {
        userId: "removed-user",
        organizationId: null,
        deviceId: null,
        identifier: null,
        type: 6,
        payload: { userId: "removed-user", date: expect.any(String) },
        clientType: null,
        installationId: null,
      },
    ]);
  });
  it("stays disabled unless both credentials and a valid region are present", () => {
    expect(getPushRelayStatus(bindings())).toEqual({
      enabled: false,
      region: "US",
      installationIdConfigured: false,
      installationKeyConfigured: false,
      reason: "missing_credentials",
      environmentOverrides: [],
    });
    expect(
      getPushRelayStatus(
        bindings({ PUSH_INSTALLATION_ID: "id", PUSH_INSTALLATION_KEY: "key" }),
      ),
    ).toMatchObject({ enabled: true, region: "US", reason: "ready" });
    expect(
      getPushRelayStatus(
        bindings({
          PUSH_INSTALLATION_ID: "id",
          PUSH_INSTALLATION_KEY: "key",
          PUSH_REGION: "invalid",
        }),
      ),
    ).toMatchObject({ enabled: false, reason: "invalid_region" });
  });

  it("does not make network requests while disabled", async () => {
    const fetcher = vi.fn();
    await expect(
      publishPushVaultChange(bindings(), "user", null, null, 1, {
        fetcher: fetcher as typeof fetch,
        cache: null,
      }),
    ).resolves.toBe(false);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("authenticates and registers a mobile device in the selected region", async () => {
    const requests: Array<{ url: string; init?: RequestInit }> = [];
    const fetcher = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        requests.push({ url, init });
        return url.endsWith("/connect/token")
          ? Response.json({ access_token: "relay-token", expires_in: 600 })
          : new Response(null, { status: 200 });
      },
    ) as typeof fetch;
    const env = bindings({
      PUSH_INSTALLATION_ID: "installation-id",
      PUSH_INSTALLATION_KEY: "installation-key",
      PUSH_REGION: "EU",
    });

    await expect(
      registerPushDevice(
        env,
        {
          deviceId: "push-id",
          pushToken: "mobile-token",
          userId: "user-id",
          type: 0,
          identifier: "device-id",
          organizationIds: ["org-id"],
        },
        { fetcher, cache: null },
      ),
    ).resolves.toBe(true);

    expect(requests.map(({ url }) => url)).toEqual([
      "https://identity.bitwarden.eu/connect/token",
      "https://push.bitwarden.eu/push/register",
    ]);
    expect(String(requests[0]?.init?.body)).toContain(
      "client_id=installation.installation-id",
    );
    expect(requests[0]?.init?.body).not.toBeNull();
    expect(requests[1]?.init?.headers).toMatchObject({
      authorization: "Bearer relay-token",
    });
    expect(JSON.parse(String(requests[1]?.init?.body))).toMatchObject({
      deviceId: "push-id",
      pushToken: "mobile-token",
      installationId: "installation-id",
    });
  });

  it.each([404, 405, 503])(
    "handles a %s response to the current unregister endpoint",
    async (status) => {
      const fetcher = vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(Response.json({ access_token: "relay-token" }))
        .mockResolvedValueOnce(new Response(null, { status }))
        .mockResolvedValueOnce(new Response(null, { status: 200 }));
      const request = unregisterPushDevice(workerRelayBindings, "push-id", {
        fetcher,
        cache: null,
      });
      const deleteUrl = "https://push.bitwarden.com/push/delete";
      if (status === 503) {
        await expect(request).rejects.toThrow("Push relay returned 503");
        expect(fetcher.mock.calls.map(([url]) => url).slice(1)).toEqual([
          deleteUrl,
        ]);
      } else {
        await expect(request).resolves.toBe(true);
        expect(fetcher.mock.calls.map(([url]) => url).slice(1)).toEqual([
          deleteUrl,
          `${deleteUrl}/push-id`,
        ]);
      }
      expect(JSON.parse(String(fetcher.mock.calls[1]?.[1]?.body))).toEqual({
        id: "push-id",
      });
    },
  );

  it("sends scoped Bitwarden sync payloads through the relay", async () => {
    const bodies: unknown[] = [];
    const fetcher = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        if (String(input).endsWith("/connect/token"))
          return Response.json({ access_token: "token", expires_in: 600 });
        bodies.push(JSON.parse(String(init?.body)));
        return new Response(null, { status: 200 });
      },
    ) as typeof fetch;
    const env = workerRelayBindings;
    await publishPushVaultChange(
      env,
      "user-id",
      null,
      "device-id",
      1_786_579_200,
      { fetcher, cache: null },
    );
    await publishPushVaultChange(env, "user-id", null, null, 1_786_579_200, {
      fetcher,
      cache: null,
      syncSettings: true,
    });
    const resource = {
      resource: "cipher",
      operation: "update",
      id: "cipher-id",
      resourceRevisionDate: "2026-08-13T00:00:01.000Z",
    } as const;
    await publishPushVaultChange(
      env,
      "user-id",
      null,
      "device-id",
      1_786_579_200,
      {
        fetcher,
        cache: null,
        resource,
      },
    );
    await publishPushVaultChange(
      env,
      "user-id",
      "org-id",
      "device-id",
      1_786_579_200,
      {
        fetcher,
        cache: null,
        resource,
      },
    );
    expect(bodies).toEqual([
      {
        userId: "user-id",
        organizationId: null,
        deviceId: null,
        identifier: "device-id",
        type: 5,
        payload: {
          userId: "user-id",
          date: "2026-08-13T00:00:00.000Z",
        },
        clientType: null,
        installationId: null,
      },
      {
        userId: "user-id",
        organizationId: null,
        deviceId: null,
        identifier: null,
        type: 10,
        payload: {
          userId: "user-id",
          date: "2026-08-13T00:00:00.000Z",
        },
        clientType: null,
        installationId: null,
      },
      {
        userId: "user-id",
        organizationId: null,
        deviceId: null,
        identifier: "device-id",
        type: 0,
        payload: {
          id: "cipher-id",
          userId: "user-id",
          organizationId: null,
          collectionIds: [],
          revisionDate: "2026-08-13T00:00:01.000Z",
        },
        clientType: null,
        installationId: null,
      },
      {
        userId: null,
        organizationId: "org-id",
        deviceId: null,
        identifier: "device-id",
        type: 5,
        payload: {
          userId: "user-id",
          date: "2026-08-13T00:00:00.000Z",
        },
        clientType: null,
        installationId: null,
      },
    ]);
  });

  it("addresses shared cipher pushes by account with only that account's collection IDs", async () => {
    const bodies: unknown[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      if (String(input).endsWith("/connect/token")) {
        return Response.json({ access_token: "token", expires_in: 600 });
      }
      bodies.push(JSON.parse(String(init?.body)));
      return new Response(null, { status: 200 });
    });
    await publishUserVaultPushes(
      workerRelayBindings,
      [
        {
          userId: "visible-member",
          deviceIdentifier: "origin-device",
          revisionDate: 1234,
          resource: {
            resource: "cipher",
            id: "shared-cipher",
            operation: "update",
            organizationId: "org-id",
            collectionIds: ["visible-collection"],
          },
        },
        { userId: "former-member", deviceIdentifier: null, revisionDate: 1234 },
      ],
      { fetcher, cache: null },
    );
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect(bodies).toEqual([
      expect.objectContaining({
        userId: "visible-member",
        organizationId: null,
        identifier: "origin-device",
        type: 0,
        payload: {
          id: "shared-cipher",
          userId: "visible-member",
          organizationId: "org-id",
          collectionIds: ["visible-collection"],
          revisionDate: new Date(1234_000).toISOString(),
        },
      }),
      expect.objectContaining({
        userId: "former-member",
        organizationId: null,
        identifier: null,
        type: 5,
        payload: {
          userId: "former-member",
          date: new Date(1234_000).toISOString(),
        },
      }),
    ]);
  });

  it("sends the Bitwarden auth-request response payload", async () => {
    const bodies: unknown[] = [];
    const fetcher = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        if (String(input).endsWith("/connect/token"))
          return Response.json({ access_token: "token", expires_in: 600 });
        bodies.push(JSON.parse(String(init?.body)));
        return new Response(null, { status: 200 });
      },
    ) as typeof fetch;

    await publishPushAuthRequestResponse(
      workerRelayBindings,
      "user-id",
      "request-id",
      "approving-device",
      "approving-push-id",
      { fetcher, cache: null },
    );

    expect(bodies).toEqual([
      {
        userId: "user-id",
        organizationId: null,
        deviceId: "approving-push-id",
        identifier: "approving-device",
        type: 16,
        payload: { userId: "user-id", id: "request-id" },
        clientType: null,
        installationId: null,
      },
    ]);
  });

  it("sends the Bitwarden new auth-request payload to other devices", async () => {
    const bodies: unknown[] = [];
    const fetcher = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        if (String(input).endsWith("/connect/token"))
          return Response.json({ access_token: "token", expires_in: 600 });
        bodies.push(JSON.parse(String(init?.body)));
        return new Response(null, { status: 200 });
      },
    ) as typeof fetch;

    await publishPushAuthRequest(
      workerRelayBindings,
      "user-id",
      "request-id",
      "requesting-device",
      "requesting-push-id",
      { fetcher, cache: null },
    );

    expect(bodies).toEqual([
      {
        userId: "user-id",
        organizationId: null,
        deviceId: "requesting-push-id",
        identifier: "requesting-device",
        type: 15,
        payload: { userId: "user-id", id: "request-id" },
        clientType: null,
        installationId: null,
      },
    ]);
  });
});
