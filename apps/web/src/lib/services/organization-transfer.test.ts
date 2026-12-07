import type { CipherResponse } from "@edgewarden/shared";
import { expect, test, vi } from "vitest";
import {
  decryptPasswordProtectedExport,
  encryptPasswordProtectedExport,
} from "./bitwarden-encrypted-export";
import { decryptCipher, encryptCipher } from "./cipher-crypto";
import { decryptStr, encryptStr } from "./crypto";
import {
  exportOrganizationJson,
  importOrganizationJson,
} from "./organization-transfer";
import { decryptV2VaultText, makeV2AccountKey } from "./vault-v2-crypto";

const { post, get } = vi.hoisted(() => ({ post: vi.fn(), get: vi.fn() }));

vi.mock("./rpc", () => ({
  rpc: {
    api: {
      ciphers: { "import-organization": { $post: post } },
      organizations: { ":orgId": { export: { $get: get } } },
    },
  },
  rpcJson: (response: Response) => response.json(),
  rpcVoid: () => undefined,
}));

const keys = () => ({
  encKey: crypto.getRandomValues(new Uint8Array(32)),
  macKey: crypto.getRandomValues(new Uint8Array(32)),
});

test("imports an encrypted organization export into a different organization and preserves collection links", async () => {
  const organization = keys();
  const personal = makeV2AccountKey();
  const json = JSON.stringify({
    encrypted: false,
    folders: [{ id: "folder", name: "My filing label" }],
    collections: [{ id: "source-collection", name: "Family accounts" }],
    items: [
      {
        id: "source-item",
        type: 1,
        name: "Shared login",
        organizationId: "old-org",
        collectionIds: ["source-collection"],
        folderId: "folder",
        login: { username: "name@example.test", password: "this-is-synthetic" },
      },
    ],
  });
  const password = "export-test-password";
  const encrypted = await encryptPasswordProtectedExport(json, password);
  post.mockResolvedValueOnce(new Response(null, { status: 200 }));
  expect(
    await importOrganizationJson(
      "target-org",
      encrypted,
      password,
      organization,
      personal,
    ),
  ).toEqual({ items: 1, collections: 1 });
  const { query, json: request } = post.mock.calls.at(-1)![0];
  expect(query).toEqual({ organizationId: "target-org" });
  expect(request.collectionRelationships).toEqual([{ key: 0, value: 0 }]);
  expect(request.folderRelationships).toEqual([{ key: 0, value: 0 }]);
  expect(request.collections[0].id).toBeUndefined();
  expect(JSON.stringify(request)).not.toContain("this-is-synthetic");
  expect(
    await decryptStr(
      request.collections[0].name,
      organization.encKey,
      organization.macKey,
    ),
  ).toBe("Family accounts");
  expect(
    await decryptV2VaultText(request.folders[0].name, personal),
  ).toBe("My filing label");
  const decrypted = await decryptCipher(
    request.ciphers[0] as CipherResponse,
    organization.encKey,
    organization.macKey,
  );
  expect(decrypted).toMatchObject({
    organizationId: "target-org",
    login: { password: "this-is-synthetic" },
  });

  post.mockClear();
  const invalid = JSON.stringify({
    items: [{ type: 1, collectionIds: ["missing"] }],
  });
  await expect(
    importOrganizationJson("target-org", invalid, "", organization, personal),
  ).rejects.toThrow();
  expect(post).not.toHaveBeenCalled();
});

test("exports decrypted shared items and collection IDs inside an encrypted portable file", async () => {
  const organization = keys();
  const encrypted = await encryptCipher(
    {
      type: 2,
      name: "Shared note",
      notes: "synthetic contents",
      organizationId: "org",
      collectionIds: ["one", "two"],
    },
    organization.encKey,
    organization.macKey,
  );
  get.mockResolvedValueOnce(
    Response.json({
      collections: await Promise.all(
        ["one", "two"].map(async (id) => ({
          id,
          name: await encryptStr(
            `label-${id}`,
            organization.encKey,
            organization.macKey,
          ),
        })),
      ),
      ciphers: [{ ...encrypted, id: "item", deletedDate: null }],
    }),
  );
  const password = "file-password";
  const output = await exportOrganizationJson("org", password, organization);
  expect(output).not.toContain("synthetic contents");
  expect(
    JSON.parse(
      await decryptPasswordProtectedExport(JSON.parse(output), password),
    ),
  ).toMatchObject({
    encrypted: false,
    collections: [
      { id: "one", name: "label-one" },
      { id: "two", name: "label-two" },
    ],
    items: [
      {
        name: "Shared note",
        notes: "synthetic contents",
        collectionIds: ["one", "two"],
      },
    ],
  });
});
