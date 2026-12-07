export interface VaultRealtimeClientOptions {
  getTicket: () => Promise<string>;
  onOpen?: () => Promise<void> | void;
  onRevision: (revision: number) => Promise<void> | void;
  onAuthRequest?: (authRequestId: string) => Promise<void> | void;
  onLogout?: () => Promise<void> | void;
  deviceIdentifier?: string;
  onResource?: (change: VaultResourceChange) => Promise<void> | void;
  origin?: string;
  createSocket?: (url: string) => WebSocket;
  reconnectDelayMs?: number;
}

export interface VaultResourceChange {
  resource: "cipher" | "folder" | "send";
  action: "upsert" | "delete";
  id: string;
  revisionDate: number;
  accountRevision?: number;
}

export class VaultRealtimeClient {
  readonly #getTicket: () => Promise<string>;
  readonly #onOpen: () => Promise<void> | void;
  readonly #onRevision: (revision: number) => Promise<void> | void;
  readonly #onAuthRequest: (authRequestId: string) => Promise<void> | void;
  readonly #onLogout: () => Promise<void> | void;
  readonly #deviceIdentifier: string | undefined;
  readonly #onResource: (change: VaultResourceChange) => Promise<void> | void;
  readonly #origin: string;
  readonly #createSocket: (url: string) => WebSocket;
  readonly #reconnectDelayMs: number;
  #socket: WebSocket | null = null;
  #reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  #stopped = true;
  #connecting = false;
  #vaultEvents = Promise.resolve();

  constructor(options: VaultRealtimeClientOptions) {
    this.#getTicket = options.getTicket;
    this.#onOpen = options.onOpen ?? (() => undefined);
    this.#onRevision = options.onRevision;
    this.#onAuthRequest = options.onAuthRequest ?? (() => undefined);
    this.#onLogout = options.onLogout ?? (() => undefined);
    this.#deviceIdentifier = options.deviceIdentifier;
    this.#onResource = options.onResource ?? (() => undefined);
    this.#origin = options.origin ?? window.location.origin;
    this.#createSocket = options.createSocket ?? ((url) => new WebSocket(url));
    this.#reconnectDelayMs = options.reconnectDelayMs ?? 5_000;
  }

  start(): void {
    if (!this.#stopped) return;
    this.#stopped = false;
    void this.#connect();
  }

  stop(): void {
    this.#stopped = true;
    if (this.#reconnectTimer) clearTimeout(this.#reconnectTimer);
    this.#reconnectTimer = null;
    this.#socket?.close(1000, "Client stopped");
    this.#socket = null;
  }

  async #connect(): Promise<void> {
    if (this.#stopped || this.#connecting || this.#socket) return;
    this.#connecting = true;
    try {
      const ticket = await this.#getTicket();
      if (this.#stopped) return;
      const url = new URL("/api/notifications/hub", this.#origin);
      url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
      url.searchParams.set("ticket", ticket);
      const socket = this.#createSocket(url.toString());
      this.#socket = socket;
      socket.addEventListener("open", () => {
        this.#enqueueVaultEvent(socket, this.#onOpen);
      });
      socket.addEventListener("message", (event) => {
        if (this.#socket !== socket || this.#stopped) return;
        const raw = String(event.data);
        const logout = safeParseJsonWithSchema(raw, LogoutMessageSchema);
        if (logout) {
          if (logout.contextId !== this.#deviceIdentifier) {
            this.stop();
            void Promise.resolve()
              .then(this.#onLogout)
              .catch((error) => {
                console.warn("Vault realtime logout failed", error);
              });
          }
          return;
        }
        const revision = safeParseJsonWithSchema(
          raw,
          VaultRevisionMessageSchema,
        );
        if (revision) {
          this.#enqueueVaultEvent(socket, () =>
            this.#onRevision(revision.revisionDate),
          );
          return;
        }
        const resource = safeParseJsonWithSchema(
          raw,
          VaultResourceMessageSchema,
        );
        if (resource) {
          this.#enqueueVaultEvent(socket, () => this.#onResource(resource));
          return;
        }
        const authRequest = safeParseJsonWithSchema(
          raw,
          AuthRequestMessageSchema,
        );
        if (authRequest) void this.#onAuthRequest(authRequest.authRequestId);
      });
      socket.addEventListener("close", () => {
        if (this.#socket === socket) this.#socket = null;
        this.#scheduleReconnect();
      });
      socket.addEventListener("error", () => socket.close());
    } catch {
      this.#scheduleReconnect();
    } finally {
      this.#connecting = false;
    }
  }

  #enqueueVaultEvent(socket: WebSocket, run: () => Promise<void> | void): void {
    this.#vaultEvents = this.#vaultEvents
      .then(() => {
        if (this.#socket === socket && !this.#stopped) return run();
      })
      .catch((error) => console.warn("Vault realtime callback failed", error));
  }

  #scheduleReconnect(): void {
    if (this.#stopped || this.#reconnectTimer) return;
    this.#reconnectTimer = setTimeout(() => {
      this.#reconnectTimer = null;
      void this.#connect();
    }, this.#reconnectDelayMs);
  }
}
import { safeParseJsonWithSchema } from "@edgewarden/shared";
import * as v from "valibot";

const VaultRevisionMessageSchema = v.object({
  type: v.literal("vault-revision"),
  revisionDate: v.pipe(v.number(), v.finite()),
});

const LogoutMessageSchema = v.object({
  type: v.literal("logout"),
  contextId: v.nullable(v.string()),
});

const AuthRequestMessageSchema = v.object({
  type: v.literal("auth-request"),
  authRequestId: v.pipe(v.string(), v.nonEmpty()),
  userId: v.pipe(v.string(), v.nonEmpty()),
  requestDeviceIdentifier: v.pipe(v.string(), v.nonEmpty()),
});

const VaultResourceMessageSchema = v.object({
  type: v.literal("vault-resource"),
  resource: v.picklist(["cipher", "folder", "send"]),
  action: v.picklist(["upsert", "delete"]),
  id: v.pipe(v.string(), v.nonEmpty()),
  revisionDate: v.pipe(v.number(), v.finite()),
  accountRevision: v.optional(v.pipe(v.number(), v.finite())),
});
