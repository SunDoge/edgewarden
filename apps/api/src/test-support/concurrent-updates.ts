import assert from "node:assert/strict";
import { vi } from "vitest";
import { D1Dialect } from "../services/db/d1-dialect";

// Start every write from the same snapshot, even when the runner schedules
// requests in waves. Keep D1's real conditional writes and revision batches.
export async function raceUpdates(
  table: "folders" | "collections" | "organizations" | "org_members" | "users",
  update: (index: number) => Promise<Response>,
): Promise<Response[]> {
  const count = 8;
  const ready = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const batch = D1Dialect.prototype.batch;
  let waiting = 0;
  const spy = vi
    .spyOn(D1Dialect.prototype, "batch")
    .mockImplementation(async function (this: D1Dialect, queries) {
      const first = queries[0];
      const statement = first && ("sql" in first ? first : first.compile());
      if (statement?.sql.startsWith(`update "${table}" `)) {
        if (++waiting === count) ready.resolve();
        await resume.promise;
      }
      return batch.call(this, queries);
    });
  const requests = Array.from({ length: count }, async (_, index) =>
    update(index),
  );
  try {
    // A request that finishes before the barrier indicates an unexpected path.
    await Promise.race([ready.promise, ...requests]);
    assert.equal(
      waiting,
      count,
      `Expected all requests to reach the ${table} update`,
    );
    resume.resolve();
    return await Promise.all(requests);
  } finally {
    resume.resolve();
    await Promise.allSettled(requests);
    spy.mockRestore();
  }
}
