import assert from "node:assert/strict";
import { test } from "vitest";
import { classifyResourceChange } from "./realtime";

test("classifies precise vault resource mutations", async () => {
  assert.deepEqual(
    await classifyResourceChange(
      "POST",
      "/api/ciphers",
      Response.json({
        id: "cipher-id",
        organizationId: null,
        revisionDate: "2026-12-07T00:00:00.000Z",
      }),
    ),
    {
      resource: "cipher",
      action: "upsert",
      operation: "create",
      id: "cipher-id",
      organizationId: null,
      resourceRevisionDate: "2026-12-07T00:00:00.000Z",
    },
  );
  assert.deepEqual(
    await classifyResourceChange(
      "PUT",
      "/api/ciphers/cipher-id/delete",
      new Response(null),
    ),
    {
      resource: "cipher",
      action: "upsert",
      operation: "update",
      id: "cipher-id",
    },
  );
  assert.deepEqual(
    await classifyResourceChange(
      "DELETE",
      "/api/ciphers/cipher-id",
      new Response(null),
    ),
    {
      resource: "cipher",
      action: "delete",
      operation: "delete",
      id: "cipher-id",
    },
  );
  assert.deepEqual(
    await classifyResourceChange(
      "POST",
      "/api/sends/file/v2",
      Response.json({ sendResponse: { id: "send-id" } }),
    ),
    { resource: "send", action: "upsert", operation: "create", id: "send-id" },
  );
  assert.deepEqual(
    await classifyResourceChange(
      "DELETE",
      "/api/folders/folder-id",
      new Response(null),
    ),
    {
      resource: "folder",
      action: "delete",
      operation: "delete",
      id: "folder-id",
    },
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
      "/api/folders/all",
      new Response(null),
    ),
    null,
  );
});
