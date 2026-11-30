import * as m from "#lib/paraglide/messages.js";
import type {
  CipherResponse,
  CollectionResponse,
  FolderResponse,
  ProfileOrganizationResponse,
  SyncResponse,
} from "@edgewarden/shared";
import type { VaultCipher } from "#lib/services/vault-types.ts";
import type { DecryptedSend } from "#lib/services/send-crypto.ts";
import { logout as apiLogout } from "#lib/services/api-auth.ts";
import { fetchCipherApi, syncVault } from "#lib/services/api-vault.ts";
import { fetchFolderApi } from "#lib/services/api-folders.ts";
import { fetchSendApi } from "#lib/services/api-sends.ts";
import {
  base64ToBytes,
  bytesToBase64,
  decryptBw,
  deriveMasterKey,
  hkdfExpand,
} from "#lib/services/crypto.ts";
import {
  clearVaultSnapshot,
  loadVaultSnapshot,
  saveValidatedVaultSnapshot,
  updateVaultSnapshotResource,
  type VaultSnapshot,
} from "#lib/services/vault-db.ts";
import {
  broadcastVaultEvent,
  subscribeToVaultEvents,
  type VaultEvent,
} from "#lib/services/vault-events.ts";
import {
  applyOrganizationAccess,
  hydrateEncryptedVaultSnapshot,
} from "#lib/services/vault-hydration.ts";
import { decryptCipher } from "#lib/services/cipher-crypto.ts";
import { decryptStr } from "#lib/services/crypto.ts";
import { decryptOwnedSend } from "#lib/services/send-crypto.ts";
import type { EncryptedOwnedSend } from "#lib/services/send-types.ts";
import type { VaultResourceChange } from "#lib/services/vault-realtime.ts";

// ── Types ─────────────────────────────────────────────────────────────────────

type SyncStatus = "idle" | "syncing" | "offline" | "error";

interface VaultState {
  ciphers: VaultCipher[];
  folders: FolderResponse[];
  collections: CollectionResponse[];
  organizations: ProfileOrganizationResponse[];
  sends: DecryptedSend[];
  profile: SyncResponse["profile"] | null;
  syncedAt: number | null;
  status: SyncStatus;
  error: string | null;
  warning: string | null;
}

// ── Reactive state ────────────────────────────────────────────────────────────

let initialMasterKey: ArrayBuffer | null = null;
let initialSymEncKey: Uint8Array | null = null;
let initialSymMacKey: Uint8Array | null = null;

if (typeof window !== "undefined" && import.meta.env.DEV) {
  const mk = sessionStorage.getItem("dev_master_key");
  const sek = sessionStorage.getItem("dev_sym_enc_key");
  const smk = sessionStorage.getItem("dev_sym_mac_key");
  if (mk && sek && smk) {
    try {
      initialMasterKey = base64ToBytes(mk).buffer as ArrayBuffer;
      initialSymEncKey = base64ToBytes(sek);
      initialSymMacKey = base64ToBytes(smk);
    } catch (e) {
      console.error("Failed to restore keys from sessionStorage:", e);
    }
  }
}

/** Master key lives in memory only in production; in development, it is restored from sessionStorage to persist across hot reloads */
let _masterKey = $state<ArrayBuffer | null>(initialMasterKey);
let _symEncKey = $state<Uint8Array | null>(initialSymEncKey);
let _symMacKey = $state<Uint8Array | null>(initialSymMacKey);
const _organizationKeys = new Map<
  string,
  { encKey: Uint8Array; macKey: Uint8Array }
>();

function persistDevKeys() {
  if (typeof window !== "undefined" && import.meta.env.DEV) {
    if (_masterKey && _symEncKey && _symMacKey) {
      sessionStorage.setItem(
        "dev_master_key",
        bytesToBase64(new Uint8Array(_masterKey)),
      );
      sessionStorage.setItem("dev_sym_enc_key", bytesToBase64(_symEncKey));
      sessionStorage.setItem("dev_sym_mac_key", bytesToBase64(_symMacKey));
    } else {
      sessionStorage.removeItem("dev_master_key");
      sessionStorage.removeItem("dev_sym_enc_key");
      sessionStorage.removeItem("dev_sym_mac_key");
    }
  }
}

let _vault = $state<VaultState>({
  ciphers: [],
  folders: [],
  collections: [],
  organizations: [],
  sends: [],
  profile: null,
  syncedAt: null,
  status: "idle",
  error: null,
  warning: null,
});
let syncPromise: Promise<void> | null = null;
let resourceUpdateQueue = Promise.resolve();
let vaultGeneration = 0;
let fullSyncRevision: number | null = null;
let unlockPromise: Promise<void> | null = null;
let resolveUnlock: (() => void) | null = null;
let rejectUnlock: ((reason?: unknown) => void) | null = null;

function beginUnlockWait(): Promise<void> {
  if (vault.isUnlocked) return Promise.resolve();
  if (!unlockPromise) {
    unlockPromise = new Promise<void>((resolve, reject) => {
      resolveUnlock = resolve;
      rejectUnlock = reject;
    }).finally(() => {
      unlockPromise = null;
      resolveUnlock = null;
      rejectUnlock = null;
    });
  }
  return unlockPromise;
}

function markVaultUnlocked(): void {
  resolveUnlock?.();
}

// ── Public reactive surface ───────────────────────────────────────────────────

/**
 * Read-only reactive view of the vault.
 * Access any property inside a Svelte component or effect to subscribe.
 */
export const vault = {
  get isUnlocked() {
    return _symEncKey !== null && _symMacKey !== null;
  },
  get ciphers() {
    return _vault.ciphers;
  },
  get folders() {
    return _vault.folders;
  },
  get collections() {
    return _vault.collections;
  },
  get organizations() {
    return _vault.organizations;
  },
  get sends() {
    return _vault.sends;
  },
  get profile() {
    return _vault.profile;
  },
  get syncedAt() {
    return _vault.syncedAt;
  },
  get status() {
    return _vault.status;
  },
  get error() {
    return _vault.error;
  },
  get warning() {
    return _vault.warning;
  },
  get isOffline() {
    return _vault.status === "offline";
  },
  get isSyncing() {
    return _vault.status === "syncing";
  },
  get symEncKey() {
    return _symEncKey;
  },
  get symMacKey() {
    return _symMacKey;
  },
};

export function getOrganizationKey(
  organizationId: string,
): { encKey: Uint8Array; macKey: Uint8Array } | null {
  const key = _organizationKeys.get(organizationId);
  return key
    ? { encKey: new Uint8Array(key.encKey), macKey: new Uint8Array(key.macKey) }
    : null;
}

export { applyOrganizationAccess };

// ── Private Key Setup & Decryption ──────────────────────────────────────────

async function setupUserKeys(profileKey: string): Promise<void> {
  if (!_masterKey) throw new Error("Vault is locked");

  const generation = vaultGeneration;
  const masterKey = new Uint8Array(_masterKey);
  const encKey = await hkdfExpand(masterKey, "enc", 32);
  const macKey = await hkdfExpand(masterKey, "mac", 32);
  const keyBytes = await decryptBw(profileKey, encKey, macKey);

  assertVaultGeneration(generation);
  if (!keyBytes || keyBytes.length < 64) throw new Error("Invalid profile key");
  _symEncKey = keyBytes.slice(0, 32);
  _symMacKey = keyBytes.slice(32, 64);
  persistDevKeys();
}

async function hydrateVaultSnapshot(
  snapshot: Omit<VaultSnapshot, "accountId">,
  status: SyncStatus,
): Promise<void> {
  if (!_symEncKey || !_symMacKey) throw new Error("Vault is locked");
  const generation = vaultGeneration;
  const hydrated = await hydrateEncryptedVaultSnapshot(snapshot, {
    encKey: _symEncKey,
    macKey: _symMacKey,
  });
  assertVaultGeneration(generation);
  _organizationKeys.clear();
  for (const [id, keys] of hydrated.organizationKeys)
    _organizationKeys.set(id, keys);
  _vault.folders = hydrated.folders;
  _vault.collections = hydrated.collections;
  _vault.ciphers = hydrated.ciphers;
  _vault.organizations = hydrated.organizations;
  _vault.sends = hydrated.sends;
  _vault.profile = hydrated.profile;
  _vault.syncedAt = hydrated.syncedAt;
  _vault.warning = hydrated.warning;
  _vault.status = status;
}

// ── Actions ───────────────────────────────────────────────────────────────────

/**
 * Pull vault from server; fall back to IndexedDB when offline.
 * Requires master key to already be set.
 */
function assertVaultGeneration(generation: number): void {
  if (generation !== vaultGeneration) throw new Error("Vault session changed");
}

async function performVaultSync(generation: number): Promise<void> {
  assertVaultGeneration(generation);
  _vault.status = "syncing";
  _vault.error = null;
  _vault.warning = null;

  try {
    const { data, revision } = await syncVault();
    assertVaultGeneration(generation);

    // Decrypt keys in memory
    if (!_symEncKey || !_symMacKey) await setupUserKeys(data.profile.key);
    markVaultUnlocked();
    const syncedAt = Date.now();
    await hydrateVaultSnapshot(
      {
        ciphers: data.ciphers,
        folders: data.folders,
        collections: data.collections,
        sends: data.sends as Record<string, unknown>[],
        profile: data.profile,
        syncedAt,
      },
      "idle",
    );
    assertVaultGeneration(generation);
    fullSyncRevision = _vault.warning ? null : revision;

    // Only replace the last known-good encrypted snapshot after every key and
    // ciphertext required by this sync has passed validation. A partial sync is
    // usable online, but must not destroy a complete offline snapshot.
    try {
      const saved = await saveValidatedVaultSnapshot(
        {
          ciphers: data.ciphers,
          folders: data.folders,
          collections: data.collections,
          sends: data.sends as Record<string, unknown>[],
          profile: data.profile,
        },
        !_vault.warning,
      );
      if (saved) {
        assertVaultGeneration(generation);
        broadcastVaultEvent({
          type: "snapshot-updated",
          accountId: data.profile.id,
        });
      }
    } catch (cacheError) {
      assertVaultGeneration(generation);
      console.error("Failed to update encrypted vault cache", cacheError);
      _vault.warning =
        m.ui_vault_synced_but_the_offline_cache_could_not_be_updated();
    }
  } catch (error) {
    assertVaultGeneration(generation);
    fullSyncRevision = null;
    console.error("Sync error:", error);
    // Network unavailable — try the local cache
    const cached = await loadVaultSnapshot();
    assertVaultGeneration(generation);
    if (cached) {
      try {
        // Initialize keys from cached snapshot
        await setupUserKeys(cached.profile.key);
        markVaultUnlocked();
        await hydrateVaultSnapshot(cached, "offline");
      } catch (decErr) {
        assertVaultGeneration(generation);
        _vault.status = "error";
        _vault.error =
          m.ui_unable_to_decrypt_the_local_cache_your_password_may_have_changed();
        rejectUnlock?.(decErr);
        throw decErr;
      }
    } else {
      _vault.status = "error";
      _vault.error =
        m.ui_you_are_offline_and_no_local_cache_is_available_log_in_online_first();
      rejectUnlock?.(error);
      throw new Error(_vault.error);
    }
  }
}

export function syncVaultData(): Promise<void> {
  if (!syncPromise) {
    const generation = vaultGeneration;
    const syncing = resourceUpdateQueue
      .then(() => performVaultSync(generation))
      .finally(() => {
        if (syncPromise === syncing) syncPromise = null;
      });
    syncPromise = syncing;
  }
  return syncPromise;
}

export async function reconcileVaultData(): Promise<void> {
  const generation = vaultGeneration;
  // A sync already in flight may have read before the revision being reconciled.
  await syncPromise?.catch(() => undefined);
  assertVaultGeneration(generation);
  await syncVaultData();
}

export async function getFullSyncRevision(): Promise<number | null> {
  const generation = vaultGeneration;
  await syncPromise?.catch(() => undefined);
  return generation === vaultGeneration ? fullSyncRevision : null;
}

function replaceById<T extends { id: string }>(items: T[], value: T): T[] {
  const index = items.findIndex((item) => item.id === value.id);
  if (index < 0) return [...items, value];
  const next = [...items];
  next[index] = value;
  return next;
}

async function performVaultResourceUpdate(
  change: VaultResourceChange,
  generation: number,
): Promise<void> {
  assertVaultGeneration(generation);
  if (!_symEncKey || !_symMacKey || !_vault.profile)
    throw new Error("Vault is not ready for an incremental update");
  const accountId = _vault.profile.id;
  let encrypted:
    | CipherResponse
    | FolderResponse
    | EncryptedOwnedSend
    | undefined;

  if (change.action === "upsert") {
    if (change.resource === "cipher")
      encrypted = await fetchCipherApi(change.id);
    else if (change.resource === "folder")
      encrypted = await fetchFolderApi(change.id);
    else encrypted = await fetchSendApi(change.id);
  }
  assertVaultGeneration(generation);

  if (change.resource === "cipher") {
    if (change.action === "delete") {
      _vault.ciphers = _vault.ciphers.filter((item) => item.id !== change.id);
    } else {
      const cipher = encrypted as CipherResponse;
      const keys = cipher.organizationId
        ? _organizationKeys.get(cipher.organizationId)
        : { encKey: _symEncKey, macKey: _symMacKey };
      if (!keys) throw new Error("Organization key unavailable");
      const decrypted = await decryptCipher(cipher, keys.encKey, keys.macKey);
      assertVaultGeneration(generation);
      _vault.ciphers = replaceById(
        _vault.ciphers,
        applyOrganizationAccess([decrypted], _vault.collections)[0],
      );
    }
  } else if (change.resource === "folder") {
    if (change.action === "delete") {
      _vault.folders = _vault.folders.filter((item) => item.id !== change.id);
    } else {
      const folder = encrypted as FolderResponse;
      const name = await decryptStr(folder.name, _symEncKey, _symMacKey);
      assertVaultGeneration(generation);
      _vault.folders = replaceById(_vault.folders, {
        ...folder,
        name,
      });
    }
  } else if (change.action === "delete") {
    _vault.sends = _vault.sends.filter((item) => item.id !== change.id);
  } else {
    const send = await decryptOwnedSend(
      encrypted as EncryptedOwnedSend,
      _symEncKey,
      _symMacKey,
    );
    assertVaultGeneration(generation);
    _vault.sends = replaceById(_vault.sends, send);
  }

  const saved = await updateVaultSnapshotResource(
    accountId,
    change.resource,
    change.action,
    change.id,
    encrypted as
      | CipherResponse
      | FolderResponse
      | Record<string, unknown>
      | undefined,
  );
  assertVaultGeneration(generation);
  if (!saved) throw new Error("Encrypted vault snapshot is unavailable");
  _vault.syncedAt = Date.now();
  _vault.status = "idle";
  _vault.error = null;
  broadcastVaultEvent({ type: "snapshot-updated", accountId });
}

export function applyVaultResourceUpdate(
  change: VaultResourceChange,
): Promise<void> {
  const pendingSync = syncPromise;
  const generation = vaultGeneration;
  const update = resourceUpdateQueue
    .then(() => pendingSync)
    .then(() => performVaultResourceUpdate(change, generation));
  resourceUpdateQueue = update.catch(() => undefined);
  return update;
}

/**
 * Start the first sync but only block navigation until the user key is ready.
 * The shared sync promise continues hydrating and caching behind the vault UI.
 */
export async function prepareVaultNavigation(): Promise<void> {
  const unlocked = beginUnlockWait();
  const syncing = syncVaultData();
  syncing.catch(() => undefined);
  await unlocked;
}

/** Ensure the first decrypted snapshot exists before rendering vault routes. */
export function ensureVaultData(): Promise<void> {
  return _vault.profile ? Promise.resolve() : syncVaultData();
}

/**
 * Derive master key from the user's master password and sync the vault.
 * KDF settings are read from the cached profile so this works offline.
 */
export async function unlock(password: string): Promise<void> {
  const cached = await loadVaultSnapshot();
  if (!cached) {
    throw new Error(
      m.ui_no_local_cache_is_available_log_in_online_before_using_offline_features(),
    );
  }

  const { email, kdfIterations } = cached.profile;
  _masterKey = await deriveMasterKey(password, email, kdfIterations);

  // Setup local keys and perform decryption from cache first (so UI updates instantly)
  await setupUserKeys(cached.profile.key);
  await hydrateVaultSnapshot(cached, "idle");

  // Attempt online sync in the background
  try {
    await syncVaultData();
  } catch (e) {
    console.warn(
      "Background sync failed during unlock, running in offline mode",
      e,
    );
  }
}

/**
 * Set master key directly (called after a fresh login/sync).
 */
export function setMasterKey(key: ArrayBuffer): void {
  _masterKey = key;
}

/** Set a user key recovered through a WebAuthn PRF credential. */
export function setSymmetricKeys(encKey: Uint8Array, macKey: Uint8Array): void {
  if (encKey.length !== 32 || macKey.length !== 32)
    throw new Error("Invalid vault key");
  _symEncKey = new Uint8Array(encKey);
  _symMacKey = new Uint8Array(macKey);
  persistDevKeys();
  markVaultUnlocked();
}

/**
 * Lock the vault: clear master key and in-memory data.
 * IndexedDB cache is kept for the next offline unlock.
 */
function clearVaultMemory(): void {
  vaultGeneration++;
  fullSyncRevision = null;
  syncPromise = null;
  resourceUpdateQueue = Promise.resolve();
  _masterKey = null;
  _symEncKey = null;
  _symMacKey = null;
  _organizationKeys.clear();
  persistDevKeys();
  _vault = {
    ciphers: [],
    folders: [],
    collections: [],
    organizations: [],
    sends: [],
    profile: null,
    syncedAt: null,
    status: "idle",
    error: null,
    warning: null,
  };
}

export function lock(): void {
  clearVaultMemory();
  broadcastVaultEvent({ type: "locked" });
}

/**
 * Full logout: lock vault, clear IndexedDB cache, clear auth token.
 */
export async function logout(): Promise<void> {
  clearVaultMemory();
  await clearVaultSnapshot();
  broadcastVaultEvent({ type: "logged-out" });
  await apiLogout();
}

async function applyRemoteVaultEvent(event: VaultEvent): Promise<void> {
  if (event.type === "locked") {
    clearVaultMemory();
    window.location.replace("/vault/unlock?reason=remote");
    return;
  }
  if (event.type === "logged-out") {
    clearVaultMemory();
    void apiLogout();
    window.location.replace("/login?reason=remote");
    return;
  }
  if (
    !_symEncKey ||
    !_symMacKey ||
    _vault.status === "syncing" ||
    _vault.profile?.id !== event.accountId
  )
    return;
  const cached = await loadVaultSnapshot();
  if (!cached || cached.accountId !== event.accountId) return;
  _vault.warning = null;
  await hydrateVaultSnapshot(cached, "idle");
}

if (typeof window !== "undefined") {
  subscribeToVaultEvents((event) => {
    void applyRemoteVaultEvent(event).catch((error) =>
      console.error("Failed to apply vault event from another tab", error),
    );
  });
}
