import assert from "node:assert/strict";
import {
  encryptBw,
  encryptBwFileData,
} from "../apps/web/src/lib/services/crypto.ts";
import type { VaultSymmetricKey } from "../apps/web/src/lib/services/vault-v2-crypto.ts";

export async function localExplorerResult<T>(
  server: URL,
  path: string,
  body?: object,
) {
  assert.equal(server.hostname, "127.0.0.1");
  const explorer = new URL("/cdn-cgi/local/explorer/api/", server);
  const response = await fetch(new URL(path, explorer), {
    method: body ? "POST" : "GET",
    headers: { "content-type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(5_000),
  });
  assert(
    response.ok,
    `Local Explorer returned HTTP ${response.status} for ${path.split("?")[0]}`,
  );
  const { result, success } = (await response.json()) as {
    result: T;
    success: boolean;
  };
  assert(success, "Local Explorer operation failed");
  return result;
}

export async function localD1Path(server: URL) {
  const databases = await localExplorerResult<{ uuid: string }[]>(
    server,
    "d1/database",
  );
  assert.equal(databases.length, 1, "Expected one isolated D1 database");
  return `d1/database/${encodeURIComponent(databases[0].uuid)}/raw`;
}

export async function createLegacyAttachmentFixture(
  server: URL,
  token: string,
  cipherId: string,
  vaultKey: VaultSymmetricKey,
) {
  assert.equal(server.hostname, "127.0.0.1");
  assert(vaultKey.algorithm === "legacy", "Expected a V1 fixture account");
  const name = "legacy-attachment.txt";
  const contents = Buffer.from(
    "Legacy attachment encrypted with the vault key\n",
  );
  const { encKey, macKey } = vaultKey;
  const encrypted = await encryptBwFileData(contents, encKey, macKey);
  const reservation = await fetch(
    new URL(`/api/ciphers/${cipherId}/attachment/v2`, server),
    {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        fileName: await encryptBw(
          new TextEncoder().encode(name),
          encKey,
          macKey,
        ),
        key: await encryptBw(
          crypto.getRandomValues(new Uint8Array(64)),
          encKey,
          macKey,
        ),
        fileSize: encrypted.byteLength,
      }),
      signal: AbortSignal.timeout(5_000),
    },
  );
  assert.equal(reservation.status, 200, await reservation.clone().text());
  const { attachmentId, url } = (await reservation.json()) as {
    attachmentId: string;
    url: string;
  };
  const uploadUrl = new URL(url);
  assert.equal(uploadUrl.origin, server.origin);
  const uploaded = await fetch(uploadUrl, {
    method: "PUT",
    body: Buffer.from(encrypted),
    signal: AbortSignal.timeout(5_000),
  });
  assert.equal(uploaded.status, 201, await uploaded.text());
  // Current upload endpoints require a wrapped key. Model a restored legacy
  // attachment by removing the placeholder from the isolated test database.
  await localExplorerResult(server, await localD1Path(server), {
    sql: "UPDATE attachments SET key = NULL WHERE id = ? AND cipher_id = ?",
    params: [attachmentId, cipherId],
  });
  return { attachmentId, name, contents };
}
