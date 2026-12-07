import { describe, expect, it, vi } from "vitest";
import { VaultRealtimeClient } from "./vault-realtime";

class FakeSocket extends EventTarget {
  closed = false;
  close(): void {
    this.closed = true;
    this.dispatchEvent(new Event("close"));
  }
  message(value: unknown): void {
    this.dispatchEvent(
      new MessageEvent("message", { data: JSON.stringify(value) }),
    );
  }
}

describe("vault realtime client", () => {
  it("logs out without waiting for a pending sync and ignores the originating device", async () => {
    const socket = new FakeSocket();
    const onLogout = vi.fn();
    const onOpen = vi.fn(() => new Promise<void>(() => {}));
    const createSocket = vi.fn(() => socket as unknown as WebSocket);
    const client = new VaultRealtimeClient({
      getTicket: async () => "ticket",
      origin: "https://vault.example.test",
      deviceIdentifier: "local-device",
      onRevision: vi.fn(),
      onOpen,
      onLogout,
      createSocket,
    });
    client.start();
    await vi.waitFor(() => expect(createSocket).toHaveBeenCalledOnce());
    socket.dispatchEvent(new Event("open"));
    await vi.waitFor(() => expect(onOpen).toHaveBeenCalledOnce());
    socket.message({ type: "logout", contextId: "local-device" });
    expect(socket.closed).toBe(false);
    socket.message({ type: "logout", contextId: "another-device" });
    await vi.waitFor(() => expect(onLogout).toHaveBeenCalledOnce());
    expect(socket.closed).toBe(true);
  });
  it("uses a short-lived ticket and forwards revision events", async () => {
    const socket = new FakeSocket();
    const onRevision = vi.fn();
    const onAuthRequest = vi.fn();
    const onResource = vi.fn();
    const createSocket = vi.fn(
      (_url: string) => socket as unknown as WebSocket,
    );
    const client = new VaultRealtimeClient({
      origin: "https://vault.example.test",
      getTicket: async () => "short-lived-ticket",
      onRevision,
      onAuthRequest,
      onResource,
      createSocket,
    });
    client.start();
    await vi.waitFor(() => expect(createSocket).toHaveBeenCalledOnce());
    expect(createSocket.mock.calls[0]?.[0]).toBe(
      "wss://vault.example.test/api/notifications/hub?ticket=short-lived-ticket",
    );
    socket.message({ type: "vault-revision", revisionDate: 1234 });
    socket.message({
      type: "auth-request",
      authRequestId: "request-id",
      userId: "user-id",
      requestDeviceIdentifier: "requesting-device",
    });
    socket.message({ type: "unrelated", revisionDate: 5678 });
    socket.message({
      type: "vault-resource",
      resource: "cipher",
      action: "upsert",
      id: "cipher-id",
      revisionDate: 1235,
      accountRevision: 1_235_000,
    });
    await vi.waitFor(() => expect(onResource).toHaveBeenCalledOnce());
    expect(onRevision).toHaveBeenCalledExactlyOnceWith(1234);
    expect(onAuthRequest).toHaveBeenCalledExactlyOnceWith("request-id");
    expect(onResource).toHaveBeenCalledExactlyOnceWith({
      type: "vault-resource",
      resource: "cipher",
      action: "upsert",
      id: "cipher-id",
      revisionDate: 1235,
      accountRevision: 1_235_000,
    });
    client.stop();
    expect(socket.closed).toBe(true);
  });

  it("reconciles after reconnect before applying a newer resource event", async () => {
    const first = new FakeSocket();
    const second = new FakeSocket();
    const createSocket = vi
      .fn()
      .mockReturnValueOnce(first)
      .mockReturnValueOnce(second);
    const calls: string[] = [];
    let finishReconciliation = () => {};
    const reconciliation = new Promise<void>((resolve) => {
      finishReconciliation = resolve;
    });
    const onOpen = vi.fn(async () => {
      if (createSocket.mock.calls.length === 2) {
        await reconciliation;
        calls.push("recovered missed change A");
      }
    });
    const onResource = vi.fn(() => {
      calls.push("applied change B");
    });
    const client = new VaultRealtimeClient({
      origin: "https://vault.example.test",
      getTicket: async () => "ticket",
      onOpen,
      onRevision: vi.fn(),
      onResource,
      createSocket,
      reconnectDelayMs: 0,
    });
    try {
      client.start();
      await vi.waitFor(() => expect(createSocket).toHaveBeenCalledOnce());
      first.dispatchEvent(new Event("open"));
      await vi.waitFor(() => expect(onOpen).toHaveBeenCalledOnce());
      first.close();
      await vi.waitFor(() => expect(createSocket).toHaveBeenCalledTimes(2));
      second.dispatchEvent(new Event("open"));
      second.message({
        type: "vault-resource",
        resource: "cipher",
        action: "upsert",
        id: "B",
        revisionDate: 12,
      });
      await vi.waitFor(() => expect(onOpen).toHaveBeenCalledTimes(2));
      expect(onResource).not.toHaveBeenCalled();
      finishReconciliation();
      await vi.waitFor(() =>
        expect(calls).toEqual([
          "recovered missed change A",
          "applied change B",
        ]),
      );
    } finally {
      finishReconciliation();
      client.stop();
    }
  });

  it("reconnects after a connection failure and stops retrying after disposal", async () => {
    vi.useFakeTimers();
    const getTicket = vi
      .fn()
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValue("next-ticket");
    const socket = new FakeSocket();
    const createSocket = vi.fn(
      (_url: string) => socket as unknown as WebSocket,
    );
    const client = new VaultRealtimeClient({
      origin: "http://localhost",
      getTicket,
      onRevision: vi.fn(),
      createSocket,
      reconnectDelayMs: 100,
    });
    client.start();
    await Promise.resolve();
    await vi.advanceTimersByTimeAsync(100);
    await Promise.resolve();
    expect(createSocket).toHaveBeenCalledOnce();
    client.stop();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(getTicket).toHaveBeenCalledTimes(2);
    vi.useRealTimers();
  });
});
