import { describe, expect, it, vi } from "vitest";
import { VaultRevisionWatcher } from "./vault-revision-watcher";

describe("vault revision watcher", () => {
  it("uses the first revision as a baseline and refreshes only after change", async () => {
    const revisions = [10, 10, 11, 11];
    const changed = vi.fn();
    const watcher = new VaultRevisionWatcher({
      readRevision: async () => revisions.shift() ?? 11,
      onRevision: changed,
    });
    await watcher.check();
    await watcher.check();
    await watcher.check();
    await watcher.check();
    expect(changed).toHaveBeenCalledTimes(1);
    expect(changed).toHaveBeenCalledWith(11);
  });

  it("recovers after a network failure without emitting a false change", async () => {
    let calls = 0;
    const changed = vi.fn();
    const watcher = new VaultRevisionWatcher({
      readRevision: async () => {
        calls++;
        if (calls === 1) throw new Error("offline");
        return calls === 2 ? 5 : 6;
      },
      onRevision: changed,
    });
    await watcher.check();
    await watcher.check();
    await watcher.check();
    expect(changed).toHaveBeenCalledOnce();
  });

  it("accepts realtime revisions without repeating a polling refresh", async () => {
    const changed = vi.fn();
    const watcher = new VaultRevisionWatcher({
      readRevision: async () => 11,
      onRevision: changed,
    });
    watcher.observe(11);
    await watcher.check();
    expect(changed).not.toHaveBeenCalled();
  });

  it("retries a failed reconnect sync even after observing a newer event", async () => {
    const changed = vi.fn().mockRejectedValueOnce(new Error("offline"));
    const watcher = new VaultRevisionWatcher({
      readRevision: async () => 12,
      onRevision: changed,
    });
    expect(await watcher.reconcile()).toBe(false);
    watcher.observe(12);
    expect(await watcher.check()).toBe(true);
    expect(await watcher.check()).toBe(true);
    expect(changed.mock.calls).toEqual([[12], [12]]);
  });

  it("checks the last full snapshot on open without downloading it again if current", async () => {
    let accountRevision = 10;
    const changed = vi.fn();
    const watcher = new VaultRevisionWatcher({
      readRevision: async () => accountRevision,
      onRevision: changed,
    });
    expect(await watcher.reconcile(10)).toBe(true);
    expect(changed).not.toHaveBeenCalled();
    accountRevision = 12;
    watcher.observe(12);
    expect(await watcher.reconcile(10)).toBe(true);
    expect(changed).toHaveBeenCalledExactlyOnceWith(12);
  });
});
