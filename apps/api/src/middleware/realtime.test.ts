import assert from "node:assert/strict";
import { test } from "vitest";
import { classifyResourceChange } from "./realtime";

test("classifies precise vault resource mutations", async () => {
  assert.deepEqual(
    await classifyResourceChange(
      "POST",
      "/api/ciphers",
      Response.json({ id: "cipher-id", organizationId: null }),
    ),
    {
      resource: "cipher",
      action: "upsert",
      id: "cipher-id",
      organizationId: null,
    },
  );
  assert.deepEqual(
    await classifyResourceChange(
      "PUT",
      "/api/ciphers/cipher-id/delete",
      new Response(null),
    ),
    { resource: "cipher", action: "upsert", id: "cipher-id" },
  );
  assert.deepEqual(
    await classifyResourceChange(
      "DELETE",
      "/api/ciphers/cipher-id",
      new Response(null),
    ),
    { resource: "cipher", action: "delete", id: "cipher-id" },
  );
  assert.deepEqual(
    await classifyResourceChange(
      "POST",
      "/api/sends/file/v2",
      Response.json({ sendResponse: { id: "send-id" } }),
    ),
    { resource: "send", action: "upsert", id: "send-id" },
  );
});

test("falls back to a full sync for mutations affecting multiple resources", async () => {
  assert.equal(
    await classifyResourceChange(
      "PUT",
      "/api/ciphers/delete",
      new Response(null),
    ),
    null,
  );
  assert.equal(
    await classifyResourceChange(
      "DELETE",
      "/api/folders/folder-id",
      new Response(null),
    ),
    null,
  );
});
