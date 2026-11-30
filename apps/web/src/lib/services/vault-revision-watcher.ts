export interface VaultRevisionWatcherOptions {
  readRevision: () => Promise<number>;
  onRevision: (revision: number) => Promise<void> | void;
  intervalMs?: number;
}

export class VaultRevisionWatcher {
  readonly #readRevision: () => Promise<number>;
  readonly #onRevision: (revision: number) => Promise<void> | void;
  readonly #intervalMs: number;
  #lastRevision: number | null = null;
  #timer: ReturnType<typeof setInterval> | null = null;
  #pending: Promise<boolean> | null = null;
  #needsReconciliation = false;
  #stopped = true;

  constructor(options: VaultRevisionWatcherOptions) {
    this.#readRevision = options.readRevision;
    this.#onRevision = options.onRevision;
    this.#intervalMs = options.intervalMs ?? 30_000;
  }

  check(): Promise<boolean> {
    if (!this.#pending) {
      this.#pending = this.#check().finally(() => {
        this.#pending = null;
      });
    }
    return this.#pending;
  }

  async reconcile(fullSyncRevision: number | null = null): Promise<boolean> {
    // A poll that started before the socket opened cannot establish its baseline.
    if (this.#pending) await this.#pending;
    if (fullSyncRevision === null) this.#needsReconciliation = true;
    else this.#lastRevision = fullSyncRevision;
    return this.check();
  }

  async #check(): Promise<boolean> {
    try {
      const revision = await this.#readRevision();
      if (!Number.isFinite(revision)) return false;
      if (
        this.#needsReconciliation ||
        (this.#lastRevision !== null && revision !== this.#lastRevision)
      ) {
        this.#needsReconciliation = true;
        await this.#onRevision(revision);
      }
      this.observeBaseline(revision);
      this.#needsReconciliation = false;
      return true;
    } catch {
      return false;
    }
  }

  observe(revision: number): void {
    if (!this.#needsReconciliation) this.observeBaseline(revision);
  }

  private observeBaseline(revision: number): void {
    if (!Number.isFinite(revision)) return;
    if (this.#lastRevision === null || revision > this.#lastRevision)
      this.#lastRevision = revision;
  }

  start(): void {
    if (!this.#stopped) return;
    this.#stopped = false;
    void this.check();
    this.#timer = setInterval(() => void this.check(), this.#intervalMs);
  }

  stop(): void {
    this.#stopped = true;
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = null;
  }
}
