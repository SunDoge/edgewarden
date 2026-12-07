import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { strFromU8, unzipSync } from "fflate";
import {
  deriveMasterKey,
  deriveMasterPasswordHash,
} from "../apps/web/src/lib/services/crypto.ts";

const server = process.env.BW_SERVER;
const email = process.env.BW_EMAIL;
const password = process.env.BW_PASSWORD;

if (!server || !email || !password) {
  throw new Error(
    "BW_SERVER, BW_EMAIL, and BW_PASSWORD must target a disposable compatibility-test account",
  );
}

const appDataDirectory = await mkdtemp(join(tmpdir(), "edgewarden-bw-"));
const verificationDirectory = await mkdtemp(
  join(tmpdir(), "edgewarden-bw-verify-"),
);
let session = "";
let verificationSession = "";
const folderIds = new Set<string>();
const itemIds = new Set<string>();
const sendIds = new Set<string>();

type BwOptions = {
  session?: string;
  quiet?: boolean;
  appDataDirectory?: string;
  expectFailure?: boolean;
  apiKey?: { clientId: string; clientSecret: string };
};

type BwItem = {
  id: string;
  collectionIds?: string[];
  name?: string;
  folderId?: string | null;
  favorite?: boolean;
  reprompt?: number;
  notes?: string | null;
  login?: {
    username?: string;
    password?: string | null;
    totp?: string | null;
    uris?: Array<{ match?: number | null; uri?: string }>;
  };
  fields?: Array<{ name?: string; value?: string | null; type?: number }>;
  passwordHistory?: Array<{ password: string; lastUsedDate: string }>;
  attachments?: Array<{ id: string; fileName: string }>;
  deletedDate?: string | null;
  archivedDate?: string | null;
};

type BwSend = {
  id: string;
  accessCount?: number;
  maxAccessCount?: number | null;
  expirationDate?: string | null;
  accessId?: string;
  accessUrl?: string;
  url?: string;
  name?: string;
};

const execFileAsync = promisify(execFile);

function step(message: string): void {
  console.log(`[bw compat] ${message}`);
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(
      `${message}: expected ${JSON.stringify(expected)}, received ${JSON.stringify(actual)}`,
    );
  }
}

async function bw(args: string[], options: BwOptions = {}): Promise<string> {
  let result: { stdout: string; stderr: string };
  try {
    result = await execFileAsync("bw", args, {
      env: {
        ...process.env,
        BITWARDENCLI_APPDATA_DIR: options.appDataDirectory ?? appDataDirectory,
        BW_PASSWORD: password,
        BW_SEND_PASSWORD: "edgewarden-send-password",
        BW_SESSION: options.session ?? "",
        BW_NOINTERACTION: "true",
        ...(options.apiKey
          ? {
              BW_CLIENTID: options.apiKey.clientId,
              BW_CLIENTSECRET: options.apiKey.clientSecret,
            }
          : {}),
      },
      maxBuffer: 10 * 1024 * 1024,
      timeout: 60_000,
    });
  } catch (error) {
    if (
      options.expectFailure &&
      typeof (error as { code?: unknown }).code === "number" &&
      !(error as { killed?: boolean }).killed
    )
      return "";
    throw error;
  }
  if (options.expectFailure) {
    throw new Error(`Command unexpectedly succeeded: bw ${args.join(" ")}`);
  }
  const { stdout, stderr } = result;
  if (!options.quiet && stderr.trim()) process.stderr.write(stderr);
  return stdout.trim();
}

function encode(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64");
}

async function json<T>(args: string[], options: BwOptions = {}): Promise<T> {
  return JSON.parse(await bw(args, { ...options, quiet: true })) as T;
}

async function createItem(payload: Record<string, unknown>): Promise<BwItem> {
  const item = await json<BwItem>(["create", "item", encode(payload)], {
    session,
  });
  assert(item.id, "Created item did not include an id");
  itemIds.add(item.id);
  return item;
}

async function getItem(
  id: string,
  profileSession = session,
  profileDirectory = appDataDirectory,
): Promise<BwItem> {
  return json<BwItem>(["get", "item", id], {
    session: profileSession,
    appDataDirectory: profileDirectory,
  });
}

async function sync(
  profileSession = session,
  profileDirectory = appDataDirectory,
): Promise<void> {
  await bw(["sync"], {
    session: profileSession,
    appDataDirectory: profileDirectory,
    quiet: true,
  });
}

async function verifyPortableExport(server: string, importEmail: string) {
  assert(
    new URL(server).hostname === "127.0.0.1",
    "Export testing requires an isolated local fixture",
  );
  assert(importEmail !== email, "Export testing requires a separate account");
  step("验证官方 CLI 的 JSON 迁移");
  const name = `Portable export ${crypto.randomUUID()}`;
  const folderName = `Migration folder ${crypto.randomUUID()}`;
  const folder = await json<{ id: string }>(
    ["create", "folder", encode({ name: folderName })],
    { session },
  );
  folderIds.add(folder.id);
  const passwordMarker = crypto.randomUUID();
  const item = await createItem({
    type: 1,
    name,
    folderId: folder.id,
    favorite: true,
    reprompt: 1,
    notes: "Portable export note",
    fields: [{ type: 0, name: "project", value: "edgewarden" }],
    login: {
      username: "migration-fixture",
      password: passwordMarker,
      totp: "JBSWY3DPEHPK3PXP",
      uris: [{ uri: "https://example.com", match: 3 }],
    },
  });
  const plainPath = join(appDataDirectory, "portable.json");
  const protectedPath = join(appDataDirectory, "portable-encrypted.json");
  const restrictedPath = join(appDataDirectory, "account-restricted.json");
  const passwordPath = join(appDataDirectory, "export-password");
  const exportPassword = crypto.randomUUID();
  await writeFile(passwordPath, exportPassword, { mode: 0o600 });
  await bw(["export", "--format", "json", "--output", plainPath], { session });
  await bw(
    [
      "export", "--format", "encrypted_json", "--password", exportPassword,
      "--output", protectedPath,
    ],
    { session, quiet: true },
  );
  await bw(["export", "--format", "encrypted_json", "--output", restrictedPath], {
    session,
  });
  const protectedFile = await readFile(protectedPath, "utf8");
  assert(
    JSON.parse(protectedFile).passwordProtected === true,
    "Export was not password-protected",
  );
  assert(
    !protectedFile.includes(passwordMarker),
    "Protected export contained a plaintext field",
  );

  const destination = { appDataDirectory: verificationDirectory, quiet: true };
  await bw(["config", "server", server], destination);
  verificationSession = await bw(
    ["login", importEmail, "--passwordenv", "BW_PASSWORD", "--raw"],
    destination,
  );
  const options = { ...destination, session: verificationSession };
  await bw(["import", "bitwardenjson", restrictedPath], {
    ...options,
    expectFailure: true,
  });
  for (const [index, args] of [
    [plainPath],
    [protectedPath, "--passwordfile", passwordPath],
  ].entries()) {
    await bw(["import", "bitwardenjson", ...args], options);
    await sync(verificationSession, verificationDirectory);
    const copies = await json<BwItem[]>(
      ["list", "items", "--search", name],
      options,
    );
    assertEqual(copies.length, index + 1, "Imported item count");
    const folders = await json<{ id: string; name: string }[]>(
      ["list", "folders"],
      options,
    );
    for (const copy of copies) {
      assert(copy.id !== item.id, "Imported item reused its source ID");
      assertEqual(copy.login?.username, "migration-fixture", "Imported username");
      assertEqual(copy.login?.password, passwordMarker, "Imported password");
      assertEqual(copy.login?.totp, "JBSWY3DPEHPK3PXP", "Imported TOTP secret");
      assertEqual(copy.login?.uris?.[0]?.match, 3, "Imported URI matching mode");
      assertEqual(copy.favorite, true, "Imported favorite");
      assertEqual(copy.reprompt, 1, "Imported reprompt setting");
      assertEqual(copy.notes, "Portable export note", "Imported note");
      assertEqual(copy.fields?.[0]?.value, "edgewarden", "Imported custom field");
      assertEqual(
        folders.find(({ id }) => id === copy.folderId)?.name,
        folderName,
        "Imported folder",
      );
    }
  }
  await bw(["logout"], destination);
  verificationSession = "";
  await bw(["delete", "item", item.id, "--permanent"], {
    session,
    quiet: true,
  });
  itemIds.delete(item.id);
  await bw(["delete", "folder", folder.id], { session, quiet: true });
  folderIds.delete(folder.id);
  step("明文和密码保护 JSON 均通过跨账号迁移，账号绑定的文件被拒绝");
}

async function verifyOrganizationTransfer(
  serverUrl: string,
  sourceId: string,
  destinationId: string,
  memberEmail: string,
) {
  assert(
    new URL(serverUrl).hostname === "127.0.0.1" && sourceId !== destinationId,
    "Organization transfer requires two isolated local organizations",
  );
  step("验证官方 CLI 跨组织导出和导入及集合关联");
  const options = { session, quiet: true };
  const source = ["--organizationid", sourceId];
  const destination = ["--organizationid", destinationId];
  type Collection = { id: string; name: string };
  const createCollection = (name: string) =>
    json<Collection>(
      [
        "create",
        "org-collection",
        encode({ organizationId: sourceId, name }),
        ...source,
      ],
      options,
    );
  const shared = await createCollection("Transfer shared collection");
  const restricted = await createCollection("Transfer owner collection");
  await sync();
  const loginValues = {
    username: "transfer-fixture",
    password: crypto.randomUUID(),
    totp: "JBSWY3DPEHPK3PXP",
  };
  const name = "Organization transfer login";
  const login = await createItem({ type: 1, name, login: loginValues });
  await bw(
    ["move", login.id, sourceId, encode([shared.id, restricted.id])],
    options,
  );
  const privateName = "Owner collection only";
  const note = await createItem({
    type: 2,
    name: privateName,
    notes: "Restricted transfer note",
    secureNote: { type: 0 },
  });
  await bw(["move", note.id, sourceId, encode([restricted.id])], options);
  const personal = await createItem({
    type: 2,
    name: "Personal item outside transfer",
    secureNote: { type: 0 },
  });

  const file = join(appDataDirectory, "organization-transfer.json");
  await bw(
    ["export", "--format", "json", "--output", file, ...source],
    options,
  );
  const exported = JSON.parse(await readFile(file, "utf8")) as {
    items: BwItem[];
    collections: Collection[];
  };
  assertEqual(exported.items.length, 2, "Organization-only export item count");
  assert(
    exported.items.some(({ id }) => id === login.id),
    "Export omitted the shared login",
  );
  assert(
    exported.items.some(({ id }) => id === note.id),
    "Export omitted the owner-only note",
  );
  assert(
    exported.collections.some(
      ({ id, name }) => id === shared.id && name === shared.name,
    ),
    "Export omitted the shared collection",
  );
  await bw(["import", "bitwardenjson", file, ...destination], options);
  await sync();

  const importedCollections = await json<Collection[]>(
    ["list", "org-collections", ...destination],
    options,
  );
  const importedShared = importedCollections.find(
    ({ name }) => name === shared.name,
  );
  const importedRestricted = importedCollections.find(
    ({ name }) => name === restricted.name,
  );
  assert(
    importedShared && importedRestricted,
    "Destination collections did not sync",
  );
  assert(
    importedShared.id !== shared.id && importedRestricted.id !== restricted.id,
    "Destination reused source collection IDs",
  );
  const imported = await json<BwItem[]>(
    ["list", "items", ...destination],
    options,
  );
  assertEqual(imported.length, 2, "Destination item count");
  const importedLogin = imported.find((item) => item.name === name);
  const importedNote = imported.find((item) => item.name === privateName);
  assert(
    importedLogin &&
      importedNote &&
      importedLogin.id !== login.id &&
      importedNote.id !== note.id,
    "Destination did not create new items",
  );
  itemIds.add(importedLogin.id);
  itemIds.add(importedNote.id);
  assertEqual(
    importedLogin.login?.username,
    loginValues.username,
    "Imported username",
  );
  assertEqual(
    importedLogin.login?.password,
    loginValues.password,
    "Imported password",
  );
  assertEqual(importedLogin.login?.totp, loginValues.totp, "Imported TOTP");
  assertEqual(
    JSON.stringify(importedLogin.collectionIds?.toSorted()),
    JSON.stringify([importedShared.id, importedRestricted.id].sort()),
    "Imported multi-collection links",
  );
  assertEqual(
    JSON.stringify(importedNote.collectionIds),
    JSON.stringify([importedRestricted.id]),
    "Imported restricted collection links",
  );
  assertEqual(
    (await getItem(personal.id)).name,
    personal.name,
    "Organization import preserved personal items",
  );

  const memberProfile = {
    appDataDirectory: verificationDirectory,
    quiet: true,
  };
  await bw(["config", "server", serverUrl], memberProfile);
  verificationSession = await bw(
    ["login", memberEmail, "--passwordenv", "BW_PASSWORD", "--raw"],
    memberProfile,
  );
  const memberOptions = { ...memberProfile, session: verificationSession };
  const listMemberItems = () =>
    json<BwItem[]>(["list", "items", ...destination], memberOptions);
  await sync(verificationSession, verificationDirectory);
  assertEqual(
    (await listMemberItems()).length,
    0,
    "Import did not grant member access automatically",
  );
  const members = await json<{ id: string; email: string }[]>(
    ["list", "org-members", ...destination],
    options,
  );
  const member = members.find(({ email }) => email === memberEmail);
  assert(member, "Destination member was not found");
  await bw(
    [
      "edit",
      "org-collection",
      importedShared.id,
      encode({
        organizationId: destinationId,
        name: importedShared.name,
        users: [
          {
            id: member.id,
            readOnly: true,
            hidePasswords: false,
            manage: false,
          },
        ],
      }),
      ...destination,
    ],
    options,
  );
  await sync(verificationSession, verificationDirectory);
  const visible = await listMemberItems();
  assertEqual(
    visible.length,
    1,
    "Only one imported item belongs to the granted collection",
  );
  assertEqual(visible[0].id, importedLogin.id, "Granted item identity");
  assertEqual(
    visible[0].login?.password,
    loginValues.password,
    "Member decrypted the imported login",
  );
  await bw(
    [
      "export",
      "--format",
      "json",
      "--output",
      join(verificationDirectory, "denied.json"),
      ...destination,
    ],
    { ...memberOptions, expectFailure: true },
  );
  await bw(["logout"], memberProfile);
  verificationSession = "";
  step("组织 JSON 迁移保留条目和集合关联，目标成员只看到获授权的条目");
}

async function verifyOrganization(
  serverUrl: string,
  orgId: string,
  memberEmail: string,
) {
  const checkHiddenPasswords = process.argv.includes(
    "--organization-hidden-passwords",
  );
  step("验证组织集合权限和跨成员同步");
  const options = { session, quiet: true };
  const orgArg = ["--organizationid", orgId];
  const members = await json<{ id: string; email: string }[]>(
    ["list", "org-members", ...orgArg],
    options,
  );
  const member = members.find((entry) => entry.email === memberEmail);
  assert(member, "CLI did not list the restricted member");
  const grant = {
    id: member.id,
    readOnly: true,
    hidePasswords: false,
    manage: false,
  };
  const privateCollection = await json<{ id: string }>(
    [
      "create",
      "org-collection",
      encode({ organizationId: orgId, name: "Owner only" }),
      ...orgArg,
    ],
    options,
  );
  const shared = await json<{ id: string; users: (typeof grant)[] }>(
    [
      "create",
      "org-collection",
      encode({ organizationId: orgId, name: "Shared collection", users: [grant] }),
      ...orgArg,
    ],
    options,
  );
  assertEqual(
    shared.users.some(({ id, readOnly }) => id === member.id && readOnly),
    true,
    "CLI collection grant",
  );
  await sync();
  const addNote = (name: string) =>
    createItem({ type: 2, name, secureNote: { type: 0 } });
  const { id: hiddenItem } = await addNote("Owner only note");
  await bw(
    ["move", hiddenItem, orgId, encode([privateCollection.id])],
    options,
  );
  const sharedName = checkHiddenPasswords
    ? "Shared restricted login"
    : "Shared note";
  const hiddenField = {
    name: "Fixture recovery field",
    value: crypto.randomUUID(),
    type: 1,
  };
  const visibleField = {
    name: "Fixture label",
    value: "visible field",
    type: 0,
  };
  const login = {
    username: "fixture-member",
    password: crypto.randomUUID(),
    totp: "JBSWY3DPEHPK3PXP",
  };
  const { id: visibleItem } = checkHiddenPasswords
    ? await createItem({
        type: 1,
        name: sharedName,
        login,
        fields: [hiddenField, visibleField],
      })
    : await addNote(sharedName);
  const fileName = "organization-sharing-smoke.bin";
  const source = join(appDataDirectory, fileName);
  const originalBytes = crypto.getRandomValues(new Uint8Array(4096));
  await writeFile(source, originalBytes);
  const withAttachment = await json<BwItem>(
    ["create", "attachment", "--file", source, "--itemid", visibleItem],
    options,
  );
  const originalAttachment = withAttachment.attachments?.find(
    (attachment) => attachment.fileName === fileName,
  );
  assert(originalAttachment, "Owner failed to attach the original file");
  await bw(["move", visibleItem, orgId, encode([shared.id])], options);
  await bw(["config", "server", serverUrl], {
    ...options,
    appDataDirectory: verificationDirectory,
  });
  verificationSession = await bw(
    ["login", memberEmail, "--passwordenv", "BW_PASSWORD", "--raw"],
    { appDataDirectory: verificationDirectory, quiet: true },
  );
  const memberOptions = {
    session: verificationSession,
    appDataDirectory: verificationDirectory,
    quiet: true,
  };
  const memberSync = () => sync(verificationSession, verificationDirectory);
  const listMemberItems = () =>
    json<BwItem[]>(["list", "items", ...orgArg], memberOptions);
  await memberSync();
  const memberItems = await listMemberItems();
  assertEqual(memberItems.length, 1, "Restricted member item count");
  assertEqual(memberItems[0].name, sharedName, "Member decrypted shared item");
  assertEqual(
    memberItems[0].id,
    visibleItem,
    "Restricted member item identity",
  );
  const sharedAttachment = memberItems[0].attachments?.find(
    (attachment) => attachment.fileName === fileName,
  );
  assert(sharedAttachment, "Member could not decrypt the shared filename");
  assertEqual(
    sharedAttachment.id,
    originalAttachment.id,
    "Shared attachment identity",
  );
  const downloaded = join(verificationDirectory, fileName);
  await bw(
    [
      "get",
      "attachment",
      sharedAttachment.id,
      "--itemid",
      visibleItem,
      "--output",
      downloaded,
    ],
    memberOptions,
  );
  assert(
    (await readFile(downloaded)).equals(Buffer.from(originalBytes)),
    "Member downloaded different attachment bytes after sharing",
  );
  await bw(
    [
      "edit",
      "item",
      visibleItem,
      encode({ ...memberItems[0], notes: "read-only edit" }),
    ],
    { ...memberOptions, expectFailure: true },
  );

  const editCollection = (users: (typeof grant)[]) =>
    bw(
      [
        "edit",
        "org-collection",
        shared.id,
        encode({ organizationId: orgId, name: "Shared collection", users }),
        ...orgArg,
      ],
      options,
    );
  await editCollection([{ ...grant, readOnly: false }]);
  await memberSync();
  const writableItem = await getItem(
    visibleItem,
    verificationSession,
    verificationDirectory,
  );
  await bw(
    [
      "edit",
      "item",
      visibleItem,
      encode({ ...writableItem, notes: "edited by organization member" }),
    ],
    memberOptions,
  );
  await sync();
  assertEqual(
    (await getItem(visibleItem)).notes,
    "edited by organization member",
    "Organization item edit synced",
  );

  if (checkHiddenPasswords) {
    step("验证官方 CLI 隐藏密码、TOTP 和敏感字段，并保留备注编辑能力");
    const replacementPassword = crypto.randomUUID();
    const original = await getItem(visibleItem);
    await bw(
      [
        "edit",
        "item",
        visibleItem,
        encode({
          ...original,
          login: { ...original.login, password: replacementPassword },
        }),
      ],
      options,
    );
    const beforeRestriction = await getItem(visibleItem);
    assert(
      beforeRestriction.passwordHistory?.some(
        ({ password }) => password === login.password,
      ),
      "Owner's password change did not generate a history entry",
    );
    await editCollection([{ ...grant, readOnly: false, hidePasswords: true }]);
    await memberSync();
    const restricted = (await listMemberItems()).find(
      ({ id }) => id === visibleItem,
    );
    assert(restricted, "CLI did not sync the restricted login");
    const memberView = await getItem(
      visibleItem,
      verificationSession,
      verificationDirectory,
    );
    for (const view of [restricted, memberView]) {
      assertEqual(
        view.login?.username,
        login.username,
        "Restricted username visibility",
      );
      assertEqual(
        view.login?.password ?? null,
        null,
        "Restricted password visibility",
      );
      assertEqual(view.login?.totp ?? null, null, "Restricted TOTP visibility");
      assertEqual(
        view.fields?.find(({ name }) => name === hiddenField.name)?.value ??
          null,
        null,
        "Restricted hidden field visibility",
      );
      assertEqual(
        view.fields?.find(({ name }) => name === visibleField.name)?.value,
        visibleField.value,
        "Restricted public field visibility",
      );
      assertEqual(
        view.passwordHistory?.length ?? 0,
        0,
        "Restricted password history visibility",
      );
    }
    const editedNotes = "Notes updated without access to hidden fields";
    await bw(
      [
        "edit",
        "item",
        visibleItem,
        encode({ ...memberView, notes: editedNotes }),
      ],
      memberOptions,
    );
    await sync();
    const edited = await getItem(visibleItem);
    assertEqual(edited.notes, editedNotes, "Member edit synced to owner");
    assertEqual(
      edited.login?.password,
      replacementPassword,
      "Member edit preserved the password",
    );
    assertEqual(edited.login?.totp, login.totp, "Member edit preserved TOTP");
    assertEqual(
      edited.fields?.find(({ name }) => name === hiddenField.name)?.value,
      hiddenField.value,
      "Member edit preserved the hidden field",
    );
    assertEqual(
      JSON.stringify(edited.passwordHistory),
      JSON.stringify(beforeRestriction.passwordHistory),
      "Member edit preserved password history",
    );
    step("CLI 隐藏敏感字段，备注修改同步到了所有者并保留原有敏感数据");
  }

  await editCollection([]);
  await memberSync();
  const afterRevocation = await listMemberItems();
  assertEqual(afterRevocation.length, 0, "Revoked collection access synced");

  if (
    process.argv.includes("--organization") &&
    new URL(serverUrl).hostname === "127.0.0.1"
  ) {
    step("验证撤销、恢复及移除成员后的 CLI 同步与附件授权");
    await editCollection([grant]);
    await memberSync();
    assertEqual(
      (await listMemberItems())[0]?.id,
      visibleItem,
      "Re-granted collection synced",
    );
    await bw(["archive", "item", visibleItem], memberOptions);
    const readMemberItem = () =>
      getItem(visibleItem, verificationSession, verificationDirectory);
    assert(
      Boolean((await readMemberItem()).archivedDate),
      "Read-only member could not archive their view",
    );
    await sync();
    assert(
      !(await getItem(visibleItem)).archivedDate,
      "Member's archive action changed the owner's view",
    );
    await bw(["restore", "item", visibleItem], memberOptions);
    assert(
      !(await readMemberItem()).archivedDate,
      "Member could not restore their archived view",
    );
    const personal = await json<BwItem>(
      [
        "create",
        "item",
        encode({
          type: 2,
          name: "Member's private note",
          secureNote: { type: 0 },
          notes: "Kept through membership changes",
        }),
      ],
      memberOptions,
    );
    const readPersonal = () =>
      getItem(personal.id, verificationSession, verificationDirectory);
    const request = (path: string, init?: RequestInit) =>
      fetch(new URL(path, serverUrl), {
        ...init,
        signal: AbortSignal.timeout(5_000),
      });

    async function apiSession(account: string) {
      const key = await deriveMasterKey(password, account, 600_000);
      const hash = await deriveMasterPasswordHash(key, password);
      const response = await request("/identity/connect/token", {
        method: "POST",
        body: new URLSearchParams({
          grant_type: "password",
          client_id: "cli",
          scope: "api offline_access",
          username: account,
          password: hash,
          deviceIdentifier: crypto.randomUUID(),
          deviceType: "14",
          deviceName: "Organization membership compatibility fixture",
        }),
      });
      assertEqual(response.status, 200, "Organization fixture API login");
      const { access_token: token } = (await response.json()) as {
        access_token: string;
      };
      return { authorization: `Bearer ${token}` };
    }

    const [ownerHeaders, memberHeaders] = await Promise.all([
      apiSession(email),
      apiSession(memberEmail),
    ]);
    const retryAttachmentUpload = (headers: { authorization: string }) => {
      const body = new FormData();
      body.set(
        "data",
        new File([new Uint8Array(originalBytes.byteLength)], fileName),
      );
      return request(
        `/api/ciphers/${visibleItem}/attachment/${sharedAttachment.id}`,
        {
          method: "POST",
          headers,
          body,
        },
      );
    };
    assertEqual(
      (await retryAttachmentUpload(ownerHeaders)).status,
      201,
      "Authorized direct attachment retry",
    );
    assertEqual(
      (await retryAttachmentUpload(memberHeaders)).status,
      403,
      "Read-only member cannot upload an attachment",
    );
    const memberPath = `/api/organizations/${orgId}/users/${member.id}`;
    const membership = await request(memberPath, { headers: ownerHeaders });
    assertEqual(
      membership.status,
      200,
      "Read collection grants before changing role",
    );
    const { collections } = (await membership.json()) as {
      collections: (typeof grant)[];
    };
    const setRole = async (type: 1 | 2) => {
      const response = await request(memberPath, {
        method: "PUT",
        headers: { ...ownerHeaders, "content-type": "application/json" },
        body: JSON.stringify({ type, accessAll: false, collections }),
      });
      assertEqual(
        response.status,
        200,
        "Change role without granting collection access",
      );
      await response.body?.cancel();
    };
    await setRole(1);
    await memberSync();
    const catalog = await json<{ id: string; name: string }[]>(
      ["list", "org-collections", ...orgArg],
      memberOptions,
    );
    assert(
      catalog.some(
        ({ id, name }) => id === privateCollection.id && name === "Owner only",
      ),
      "Restricted administrator could not list an unassigned collection",
    );
    assertEqual(
      (await listMemberItems()).map(({ id }) => id).join(","),
      visibleItem,
      "Restricted administrator retained only assigned vault items",
    );
    await setRole(2);
    await memberSync();
    async function changeMembership(method: "PUT" | "DELETE", suffix: string) {
      const response = await request(`${memberPath}${suffix}`, {
        method,
        headers: ownerHeaders,
      });
      assert(
        response.ok,
        `Organization member ${method} ${suffix} returned HTTP ${response.status}`,
      );
      await response.body?.cancel();
    }
    async function attachmentUrl() {
      const response = await request(
        `/api/ciphers/${visibleItem}/attachment/${sharedAttachment.id}`,
        { headers: memberHeaders },
      );
      assertEqual(response.status, 200, "Attachment link issuance");
      const { url } = (await response.json()) as { url: string };
      assertEqual(
        new URL(url).origin,
        new URL(serverUrl).origin,
        "Attachment URL origin",
      );
      return url;
    }
    async function assertDownloadStatus(url: string, status: number) {
      const response = await request(url);
      assertEqual(response.status, status, "Member's issued attachment link");
      await response.body?.cancel();
    }

    const beforeSuspension = await attachmentUrl();
    await assertDownloadStatus(beforeSuspension, 200);
    await changeMembership("PUT", "/revoke");
    await assertDownloadStatus(beforeSuspension, 404);
    await memberSync();
    assertEqual(
      (await listMemberItems()).length,
      0,
      "Revoked membership disappeared from CLI",
    );
    assertEqual(
      (await readPersonal()).notes,
      personal.notes,
      "Revocation preserved the personal vault",
    );

    await changeMembership("PUT", "/restore/vnext");
    await memberSync();
    const [restored, ...unexpected] = await listMemberItems();
    assertEqual(
      unexpected.length,
      0,
      "Restored member received only the granted collection",
    );
    assertEqual(
      restored?.id,
      visibleItem,
      "Restored membership decrypted the original item",
    );
    await bw(
      [
        "edit",
        "item",
        visibleItem,
        encode({ ...restored, notes: "read-only after restoration" }),
      ],
      { ...memberOptions, expectFailure: true },
    );
    const afterRestore = await attachmentUrl();
    await assertDownloadStatus(afterRestore, 200);
    const restoredDownload = join(
      verificationDirectory,
      "restored-attachment.bin",
    );
    await bw(
      [
        "get",
        "attachment",
        sharedAttachment.id,
        "--itemid",
        visibleItem,
        "--output",
        restoredDownload,
      ],
      memberOptions,
    );
    assert(
      (await readFile(restoredDownload)).equals(Buffer.from(originalBytes)),
      "Restored member decrypted different attachment bytes",
    );

    await changeMembership("DELETE", "");
    await assertDownloadStatus(afterRestore, 404);
    await memberSync();
    assertEqual(
      (await listMemberItems()).length,
      0,
      "Removed membership disappeared from CLI",
    );
    assertEqual(
      (await readPersonal()).notes,
      personal.notes,
      "Removal preserved the personal vault",
    );
    await bw(["delete", "item", personal.id, "--permanent"], memberOptions);
    step("撤销和移除使已签发的附件链接失效，恢复保留原权限和附件");
  }

  for (const id of [hiddenItem, visibleItem]) {
    await bw(["delete", "item", id, "--permanent"], options);
    itemIds.delete(id);
  }
  for (const id of [privateCollection.id, shared.id]) {
    await bw(["delete", "org-collection", id, ...orgArg], options);
  }
  await bw(["logout"], {
    appDataDirectory: verificationDirectory,
    quiet: true,
  });
  verificationSession = "";
  console.log(
    "[bw compat] Organization collections, shared attachments, and member synchronization passed",
  );
}

async function verifyPersonalApiKey(server: string, email: string, password: string) {
  assert(new URL(server).hostname === "127.0.0.1", "API key testing requires an isolated local fixture");
  step("验证个人 API Key 登录、解锁、同步和轮换");
  const key = await deriveMasterKey(password, email, 600_000);
  const masterPasswordHash = await deriveMasterPasswordHash(key, password);
  const request = (path: string, init: RequestInit) =>
    fetch(new URL(path, server), { ...init, signal: AbortSignal.timeout(5_000) });
  const tokenResponse = await request("/identity/connect/token", {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "password",
      username: email,
      password: masterPasswordHash,
    }),
  });
  assert(tokenResponse.ok, "Fixture password sign-in failed");
  const { access_token } = await tokenResponse.json() as { access_token: string };
  const headers = { authorization: `Bearer ${access_token}`, "content-type": "application/json" };
  const profile = await request("/api/accounts/profile", { headers });
  assert(profile.ok, "Fixture account profile lookup failed");
  const { id } = await profile.json() as { id: string };
  const apiKey = async (endpoint: "api-key" | "rotate-api-key") => {
    const response = await request(`/api/accounts/${endpoint}`, {
      method: "POST",
      headers,
      body: JSON.stringify({ masterPasswordHash }),
    });
    assert(response.ok, "Fixture API key request failed");
    const { apiKey: clientSecret } = await response.json() as { apiKey: string };
    return { clientId: `user.${id}`, clientSecret };
  };
  const original = await apiKey("api-key");
  const apiOptions = { appDataDirectory: verificationDirectory, quiet: true };
  const note = await createItem({ type: 2, name: "Personal API key fixture", secureNote: { type: 0 } });
  await bw(["config", "server", server], apiOptions);
  const apiLogin = ["login", "--apikey", "--raw"];
  const verify = async (credentials: typeof original) => {
    await bw(apiLogin, { ...apiOptions, apiKey: credentials });
    const locked = await json<{ status: string }>(["status"], apiOptions);
    assertEqual(locked.status, "locked", "API key login requires the master password to unlock");
    verificationSession = await bw(["unlock", "--passwordenv", "BW_PASSWORD", "--raw"], apiOptions);
    await sync(verificationSession, verificationDirectory);
    assertEqual(
      (await getItem(note.id, verificationSession, verificationDirectory)).name,
      note.name,
      "API key authenticated client can decrypt a synced item after unlocking",
    );
    await bw(["logout"], apiOptions);
    verificationSession = "";
  };
  await verify(original);
  const replacement = await apiKey("rotate-api-key");
  await bw(apiLogin, { ...apiOptions, apiKey: original, expectFailure: true });
  await verify(replacement);
  step("Personal API key login, unlock, sync, and rotation passed");
}

async function cleanup(): Promise<void> {
  for (const sendId of sendIds) {
    await bw(["send", "delete", sendId], { session, quiet: true }).catch(
      () => {},
    );
  }
  for (const itemId of itemIds) {
    await bw(["delete", "item", itemId, "--permanent"], {
      session,
      quiet: true,
    }).catch(() => {});
  }
  for (const folderId of folderIds) {
    await bw(["delete", "folder", folderId], {
      session,
      quiet: true,
    }).catch(() => {});
  }
  if (verificationSession) {
    await bw(["logout"], {
      quiet: true,
      appDataDirectory: verificationDirectory,
    }).catch(() => {});
  }
  await bw(["logout"], { quiet: true }).catch(() => {});
  for (const directory of [appDataDirectory, verificationDirectory]) {
    if (directory.startsWith(`${tmpdir()}/edgewarden-bw-`)) {
      await rm(directory, { recursive: true, force: true });
    }
  }
}

async function verifyPurgedVault(purge: () => Promise<void>) {
  const peer = {
    session: verificationSession,
    appDataDirectory: verificationDirectory,
  };
  const syncPeer = () => sync(peer.session, peer.appDataDirectory);
  const list = (object: string, ...flags: string[]) =>
    json<{ id: string }[]>(["list", object, ...flags], peer);
  const contains = (items: { id: string }[], id: string) =>
    items.some((item) => item.id === id);

  for (const withItems of [true, false]) {
    const folder = await json<{ id: string }>(
      ["create", "folder", encode({ name: "Purge fixture folder" })],
      { session },
    );
    folderIds.add(folder.id);
    let note: BwItem | undefined;
    let trashed: BwItem | undefined;
    if (withItems) {
      note = await createItem({
        type: 2,
        name: "Purge fixture note",
        secureNote: { type: 0 },
        folderId: folder.id,
      });
      trashed = await createItem({
        type: 2,
        name: "Purge fixture trash",
        secureNote: { type: 0 },
        folderId: folder.id,
      });
      await bw(["delete", "item", trashed.id], { session, quiet: true });
    }
    await syncPeer();
    assert(
      contains(await list("folders"), folder.id),
      "Peer did not cache the folder",
    );
    if (note && trashed) {
      assert(
        contains(await list("items"), note.id),
        "Peer did not cache the note",
      );
      assert(
        contains(await list("items", "--trash"), trashed.id),
        "Peer did not cache the trash",
      );
    }

    await purge();
    await syncPeer();
    assert(
      !contains(await list("folders"), folder.id),
      "Purged folder remained on peer",
    );
    folderIds.delete(folder.id);
    if (note && trashed) {
      assert(
        !contains(await list("items"), note.id),
        "Purged note remained on peer",
      );
      assert(
        !contains(await list("items", "--trash"), trashed.id),
        "Purged trash remained on peer",
      );
      itemIds.delete(note.id);
      itemIds.delete(trashed.id);
    }
  }
  step(
    "Peer CLI sync removed purged items, trash, and folders, including a folders-only vault",
  );
}

async function verifyVault(purge?: () => Promise<void>) {
  step("配置服务器并验证登录状态");
  await bw(["config", "server", server], { quiet: true });
  session = await bw(
    ["login", email, "--passwordenv", "BW_PASSWORD", "--raw"],
    { quiet: true },
  );
  await sync();
  const status = await json<{
    status: string;
    userEmail?: string;
    serverUrl?: string;
  }>(["status"], { session });
  assertEqual(status.status, "unlocked", "CLI vault status");
  assertEqual(status.userEmail?.toLowerCase(), email.toLowerCase(), "CLI user");
  assert(
    status.serverUrl?.replace(/\/$/, "") === server.replace(/\/$/, ""),
    "CLI status reported a different server",
  );
  await bw(["login", email, "--passwordenv", "BW_PASSWORD", "--raw"], {
    quiet: true,
    expectFailure: true,
  });
  if (process.env.BW_COMPAT_IMPORT_EMAIL) {
    await verifyPortableExport(server, process.env.BW_COMPAT_IMPORT_EMAIL);
    return;
  }
  const {
    BW_COMPAT_ORG_ID,
    BW_COMPAT_MEMBER_EMAIL,
    BW_COMPAT_DESTINATION_ORG_ID,
    BW_COMPAT_DESTINATION_MEMBER_EMAIL,
  } = process.env;
  if (process.argv.includes("--organization-transfer")) {
    assert(
      BW_COMPAT_ORG_ID &&
        BW_COMPAT_DESTINATION_ORG_ID &&
        BW_COMPAT_DESTINATION_MEMBER_EMAIL,
      "Organization transfer fixture is missing",
    );
    await verifyOrganizationTransfer(
      server,
      BW_COMPAT_ORG_ID,
      BW_COMPAT_DESTINATION_ORG_ID,
      BW_COMPAT_DESTINATION_MEMBER_EMAIL,
    );
    return;
  }
  const checkHiddenPasswords = process.argv.includes(
    "--organization-hidden-passwords",
  );
  if (checkHiddenPasswords)
    assert(
      BW_COMPAT_ORG_ID &&
        BW_COMPAT_MEMBER_EMAIL &&
        new URL(server).hostname === "127.0.0.1",
      "Hidden-password testing requires an isolated local organization fixture",
    );
  if (BW_COMPAT_ORG_ID && BW_COMPAT_MEMBER_EMAIL)
    await verifyOrganization(server, BW_COMPAT_ORG_ID, BW_COMPAT_MEMBER_EMAIL);
  if (checkHiddenPasswords) return;
  if (process.argv.includes("--api-key"))
    await verifyPersonalApiKey(server, email, password);

  step("创建、编辑和筛选文件夹");
  const folderName = `Edgewarden CLI ${Date.now()}`;
  const folder = await json<{ id: string; name: string }>(
    ["create", "folder", encode({ name: folderName })],
    { session },
  );
  folderIds.add(folder.id);
  const renamedFolder = await json<{ name: string }>(
    [
      "edit",
      "folder",
      folder.id,
      encode({ ...folder, name: `${folderName} renamed` }),
    ],
    { session },
  );
  assertEqual(renamedFolder.name, `${folderName} renamed`, "Folder edit");

  step("验证 Login、Secure Note、Card 和 Identity 项目");
  const loginItem = await createItem({
    type: 1,
    name: "Edgewarden CLI login",
    folderId: folder.id,
    favorite: true,
    reprompt: 0,
    notes: "encrypted login notes",
    fields: [
      { name: "custom-text", value: "custom-value", type: 0 },
      { name: "custom-hidden", value: "hidden-value", type: 1 },
    ],
    login: {
      username: "smoke-user",
      password: "smoke-password",
      uris: [
        { match: null, uri: "https://example.com" },
        { match: 1, uri: "https://accounts.example.com" },
      ],
      totp: "JBSWY3DPEHPK3PXP",
    },
  });
  const initialArchiveDate = "2026-09-15T11:22:33.000Z";
  const noteItem = await createItem({
    type: 2,
    name: "Edgewarden CLI secure note",
    notes: "encrypted secure note",
    favorite: false,
    reprompt: 0,
    fields: [],
    secureNote: { type: 0 },
    archivedDate: initialArchiveDate,
  });
  const cardItem = await createItem({
    type: 3,
    name: "Edgewarden CLI card",
    favorite: false,
    reprompt: 0,
    fields: [],
    card: {
      cardholderName: "Test Holder",
      brand: "Visa",
      number: "4111111111111111",
      expMonth: "12",
      expYear: "2035",
      code: "123",
    },
  });
  const identityItem = await createItem({
    type: 4,
    name: "Edgewarden CLI identity",
    favorite: false,
    reprompt: 0,
    fields: [],
    identity: {
      title: "Mx",
      firstName: "Edge",
      middleName: "",
      lastName: "Warden",
      address1: "Encrypted Street",
      city: "Test City",
      country: "Test Country",
      email: "identity@example.com",
    },
  });
  await sync();
  const roundTripped = await getItem(loginItem.id);
  assertEqual(roundTripped.login?.username, "smoke-user", "Login username");
  assertEqual(roundTripped.login?.totp, "JBSWY3DPEHPK3PXP", "Login TOTP");
  assertEqual(roundTripped.fields?.length, 2, "Custom fields");
  assertEqual(roundTripped.login?.uris?.length, 2, "Login URIs");
  assertEqual(
    (await getItem(noteItem.id)).notes,
    "encrypted secure note",
    "Note",
  );
  assertEqual((await getItem(cardItem.id)).name, "Edgewarden CLI card", "Card");
  assertEqual(
    (await getItem(identityItem.id)).name,
    "Edgewarden CLI identity",
    "Identity",
  );
  const folderItems = await json<BwItem[]>(
    ["list", "items", "--folderid", folder.id],
    { session },
  );
  assert(
    folderItems.some((item) => item.id === loginItem.id),
    "Folder item filter missed the login item",
  );
  assertEqual(
    await bw(["get", "username", loginItem.id], { session, quiet: true }),
    "smoke-user",
    "Username lookup",
  );
  assertEqual(
    await bw(["get", "password", loginItem.id], { session, quiet: true }),
    "smoke-password",
    "Password lookup",
  );

  step("验证项目编辑、归档、回收站和恢复");
  assertEqual(
    (await getItem(noteItem.id)).archivedDate,
    initialArchiveDate,
    "Archive date saved when creating a note",
  );
  await bw(["restore", "item", noteItem.id], { session, quiet: true });
  const edited = await json<BwItem>(
    [
      "edit",
      "item",
      loginItem.id,
      encode({ ...roundTripped, name: "Edgewarden CLI login edited" }),
    ],
    { session },
  );
  assertEqual(edited.name, "Edgewarden CLI login edited", "Item edit");
  await bw(["archive", "item", noteItem.id], { session, quiet: true });
  const archived = await json<BwItem[]>(["list", "items", "--archived"], {
    session,
  });
  assert(
    archived.some((item) => item.id === noteItem.id),
    "Archive response did not update the local CLI vault",
  );
  await bw(["restore", "item", noteItem.id], { session, quiet: true });
  assert(
    !(await getItem(noteItem.id)).archivedDate,
    "Unarchive response did not update the local CLI vault",
  );
  await bw(["delete", "item", cardItem.id], { session, quiet: true });
  await sync();
  const trash = await json<BwItem[]>(["list", "items", "--trash"], {
    session,
  });
  assert(
    trash.some((item) => item.id === cardItem.id),
    "Deleted item missing from trash",
  );
  await bw(["restore", "item", cardItem.id], { session, quiet: true });
  await sync();
  assert(
    !(await getItem(cardItem.id)).deletedDate,
    "Restored item remained deleted",
  );

  step("使用第二个 CLI 配置验证双向云端同步");
  await bw(["config", "server", server], {
    quiet: true,
    appDataDirectory: verificationDirectory,
  });
  verificationSession = await bw(
    ["login", email, "--passwordenv", "BW_PASSWORD", "--raw"],
    { quiet: true, appDataDirectory: verificationDirectory },
  );
  await sync(verificationSession, verificationDirectory);
  const cloudCopy = await getItem(
    loginItem.id,
    verificationSession,
    verificationDirectory,
  );
  assertEqual(cloudCopy.name, "Edgewarden CLI login edited", "A to B sync");
  const editedByB = await json<BwItem>(
    [
      "edit",
      "item",
      loginItem.id,
      encode({ ...cloudCopy, notes: "edited by verification client" }),
    ],
    { session: verificationSession, appDataDirectory: verificationDirectory },
  );
  assertEqual(editedByB.notes, "edited by verification client", "B edit");
  await sync();
  assertEqual(
    (await getItem(loginItem.id)).notes,
    "edited by verification client",
    "B to A sync",
  );
  await sync();
  assertEqual((await getItem(loginItem.id)).id, loginItem.id, "Repeated sync");

  step("上传、下载、同步和删除附件");
  const attachmentPath = join(
    appDataDirectory,
    "encrypted-smoke-attachment.bin",
  );
  const attachmentBytes = crypto.getRandomValues(new Uint8Array(4096));
  await writeFile(attachmentPath, attachmentBytes);
  const afterUpload = await json<BwItem>(
    [
      "create",
      "attachment",
      "--file",
      attachmentPath,
      "--itemid",
      loginItem.id,
    ],
    { session },
  );
  const attachmentEditNotes = "edited immediately after attachment upload";
  const afterAttachmentEdit = await json<BwItem>(
    [
      "edit",
      "item",
      loginItem.id,
      encode({ ...afterUpload, notes: attachmentEditNotes }),
    ],
    { session },
  );
  assertEqual(
    afterAttachmentEdit.notes,
    attachmentEditNotes,
    "Post-upload edit",
  );
  await sync(verificationSession, verificationDirectory);
  const itemWithAttachment = await getItem(
    loginItem.id,
    verificationSession,
    verificationDirectory,
  );
  assertEqual(
    itemWithAttachment.notes,
    attachmentEditNotes,
    "Post-upload edit sync",
  );
  const attachment = itemWithAttachment.attachments?.find(
    (candidate) => candidate.fileName === "encrypted-smoke-attachment.bin",
  );
  assert(attachment, "Second CLI did not receive attachment metadata");
  const downloadedPath = join(
    verificationDirectory,
    "downloaded-attachment.bin",
  );
  await bw(
    [
      "get",
      "attachment",
      attachment.id,
      "--itemid",
      loginItem.id,
      "--output",
      downloadedPath,
    ],
    { session: verificationSession, appDataDirectory: verificationDirectory },
  );
  assert(
    Buffer.from(await readFile(downloadedPath)).equals(
      Buffer.from(attachmentBytes),
    ),
    "Attachment bytes did not round-trip",
  );
  const zipPath = join(verificationDirectory, "vault-export.zip");
  await bw(["export", "--format", "zip", "--output", zipPath], {
    session: verificationSession,
    appDataDirectory: verificationDirectory,
  });
  const archive = unzipSync(new Uint8Array(await readFile(zipPath)));
  const { items } = JSON.parse(strFromU8(archive["data.json"])) as {
    items: BwItem[];
  };
  assert(
    items.some((item) => item.id === loginItem.id),
    "ZIP omitted test item",
  );
  const exportedAttachment = Object.entries(archive).find(([name]) =>
    name.endsWith("/encrypted-smoke-attachment.bin"),
  )?.[1];
  assert(
    exportedAttachment &&
      Buffer.from(exportedAttachment).equals(attachmentBytes),
    "Attachment bytes did not round-trip through Bitwarden ZIP export",
  );
  await bw(["delete", "attachment", attachment.id, "--itemid", loginItem.id], {
    session,
    quiet: true,
  });
  await sync(verificationSession, verificationDirectory);
  assert(
    !(await getItem(loginItem.id, verificationSession, verificationDirectory))
      .attachments?.length,
    "Attachment deletion did not sync",
  );

  step("创建、匿名读取和删除文本 Send");
  const textSend = await json<BwSend>(
    [
      "send",
      "Edgewarden encrypted send text",
      "--name",
      "Edgewarden CLI text send",
      "--password",
      "edgewarden-send-password",
      "--fullObject",
    ],
    { session },
  );
  sendIds.add(textSend.id);
  const textSendUrl = textSend.accessUrl ?? textSend.url;
  assert(textSendUrl, "Text Send did not return an access URL");
  await bw(["receive", textSendUrl], {
    quiet: true,
    appDataDirectory: verificationDirectory,
    expectFailure: true,
  });
  const receivedText = await bw(
    ["receive", textSendUrl, "--passwordenv", "BW_SEND_PASSWORD"],
    { quiet: true, appDataDirectory: verificationDirectory },
  );
  assertEqual(
    receivedText,
    "Edgewarden encrypted send text",
    "Text Send receive",
  );
  await bw(["send", "delete", textSend.id], { session, quiet: true });
  sendIds.delete(textSend.id);
  await bw(["receive", textSendUrl, "--passwordenv", "BW_SEND_PASSWORD"], {
    quiet: true,
    appDataDirectory: verificationDirectory,
    expectFailure: true,
  });

  step("修改和清除文本 Send 的访问次数上限和过期时间");
  const limitedSend = await json<BwSend>(
    ["send", "Editable Send limit", "--fullObject"],
    { session },
  );
  sendIds.add(limitedSend.id);
  const limitedUrl = limitedSend.accessUrl ?? limitedSend.url;
  assert(limitedUrl, "Limited Send did not return an access URL");
  const receiveLimited = (expectFailure = false) =>
    bw(["receive", limitedUrl], {
      quiet: true,
      appDataDirectory: verificationDirectory,
      expectFailure,
    });
  assertEqual(
    await receiveLimited(),
    "Editable Send limit",
    "Initial Send access",
  );
  await sync();
  const currentTextSend = await json<BwSend>(["send", "get", limitedSend.id], {
    session,
  });
  const expirationDate = new Date(
    Math.floor(Date.now() / 1000) * 1000 + 3_600_000,
  ).toISOString();
  const limitedTextSend = await json<BwSend>(
    [
      "send",
      "edit",
      encode({ ...currentTextSend, maxAccessCount: 1, expirationDate }),
    ],
    { session },
  );
  assertEqual(limitedTextSend.maxAccessCount, 1, "Edited text Send limit");
  assertEqual(limitedTextSend.accessCount, 1, "Text Send access count");
  assertEqual(
    limitedTextSend.expirationDate,
    expirationDate,
    "Edited Send expiration date",
  );
  await receiveLimited(true);
  const unlimitedTextSend = await json<BwSend>(
    [
      "send",
      "edit",
      encode({
        ...limitedTextSend,
        maxAccessCount: null,
        expirationDate: null,
      }),
    ],
    { session },
  );
  assertEqual(
    unlimitedTextSend.maxAccessCount ?? null,
    null,
    "Cleared Send limit",
  );
  assertEqual(
    unlimitedTextSend.expirationDate ?? null,
    null,
    "Cleared Send expiration date",
  );
  assertEqual(
    await receiveLimited(),
    "Editable Send limit",
    "Access after clearing the limit",
  );
  await bw(["send", "delete", limitedSend.id], { session, quiet: true });
  sendIds.delete(limitedSend.id);

  step("创建、下载和删除文件 Send");
  const sendFilePath = join(appDataDirectory, "edgewarden-send-file.bin");
  const sendFileBytes = crypto.getRandomValues(new Uint8Array(8192));
  await writeFile(sendFilePath, sendFileBytes);
  const fileSend = await json<BwSend>(
    [
      "send",
      sendFilePath,
      "--file",
      "--name",
      "Edgewarden CLI file send",
      "--password",
      "edgewarden-send-password",
      "--fullObject",
    ],
    { session },
  );
  sendIds.add(fileSend.id);
  const fileSendUrl = fileSend.accessUrl ?? fileSend.url;
  assert(fileSendUrl, "File Send did not return an access URL");
  await sync(verificationSession, verificationDirectory);
  const readFileSend = () =>
    json<BwSend>(["send", "get", fileSend.id], {
      session: verificationSession,
      appDataDirectory: verificationDirectory,
    });
  assertEqual((await readFileSend()).accessCount, 0, "Initial file Send access count");
  const receivedFilePath = join(
    verificationDirectory,
    "received-send-file.bin",
  );
  await bw(["receive", fileSendUrl, "--output", receivedFilePath], {
    quiet: true,
    appDataDirectory: verificationDirectory,
    expectFailure: true,
  });
  await bw(
    [
      "receive",
      fileSendUrl,
      "--passwordenv",
      "BW_SEND_PASSWORD",
      "--output",
      receivedFilePath,
    ],
    {
      quiet: true,
      appDataDirectory: verificationDirectory,
    },
  );
  assert(
    Buffer.from(await readFile(receivedFilePath)).equals(
      Buffer.from(sendFileBytes),
    ),
    "File Send bytes did not round-trip",
  );
  await sync(verificationSession, verificationDirectory);
  assertEqual((await readFileSend()).accessCount, 1, "Synced file Send access count");
  await bw(["send", "delete", fileSend.id], { session, quiet: true });
  sendIds.delete(fileSend.id);

  step("锁定、拒绝未解锁的保险库读取、解锁并再次同步");
  await bw(["lock"], { quiet: true });
  const lockedStatus = await json<{ status: string }>(["status"]);
  assertEqual(lockedStatus.status, "locked", "CLI must report a locked vault");
  await bw(["list", "items"], {
    quiet: true,
    expectFailure: true,
  });
  session = await bw(["unlock", "--passwordenv", "BW_PASSWORD", "--raw"], {
    quiet: true,
  });
  await sync();

  step("永久删除测试资源并验证不可恢复");
  for (const itemId of [...itemIds]) {
    await bw(["delete", "item", itemId, "--permanent"], {
      session,
      quiet: true,
    });
    itemIds.delete(itemId);
    await bw(["get", "item", itemId], {
      session,
      quiet: true,
      expectFailure: true,
    });
  }
  for (const folderId of [...folderIds]) {
    await bw(["delete", "folder", folderId], { session, quiet: true });
    folderIds.delete(folderId);
  }
  if (purge) await verifyPurgedVault(purge);
  console.log(
    "Bitwarden CLI extended compatibility test passed: auth/session, sync, all personal item types, lifecycle, attachments, and Sends.",
  );
}

export async function runCompatibilitySmoke(purge?: () => Promise<void>) {
  try {
    await verifyVault(purge);
  } finally {
    await cleanup();
  }
}

if (import.meta.main) await runCompatibilitySmoke();
