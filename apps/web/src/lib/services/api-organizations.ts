import { rpc, rpcJson, rpcVoid } from "./rpc";
import type { InferRequestType } from "hono/client";
import type {
  ApiList,
  OrganizationCollection,
  OrganizationInvitee,
  OrganizationMember,
  OrganizationSummary,
} from "./organization-types";

const nativeMembers = rpc.api.organizations[":orgId"].users;
const byEmail = rpc.api.edgewarden.organizations[":orgId"].invitations;

export async function emailOrganizationInvitationApi(
  orgId: string,
  payload: InferRequestType<typeof byEmail.$post>["json"],
) {
  rpcVoid(await byEmail.$post({ param: { orgId }, json: payload }));
}

export async function resendOrganizationInvitationApi(
  orgId: string,
  memberId: string,
) {
  rpcVoid(
    await nativeMembers[":memberId"].reinvite.$post({
      param: { orgId, memberId },
    }),
  );
}

export async function getOrganizationMemberPublicKeyApi(
  orgId: string,
  memberId: string,
) {
  const response = (await rpcJson(
    await nativeMembers["public-keys"].$post({
      param: { orgId },
      json: { ids: [memberId] },
    }),
  )) as ApiList<{ id: string; key: string }>;
  return response.data.find((item) => item.id === memberId)?.key;
}

export async function confirmOrganizationInvitationApi(
  orgId: string,
  memberId: string,
  key: string,
  publicKey: string,
) {
  rpcVoid(
    await nativeMembers[":memberId"].confirm.$post({
      param: { orgId, memberId },
      json: { key, publicKey },
    }),
  );
}

export async function previewOrganizationInvitationApi(
  memberId: string,
  token: string,
) {
  return (await rpcJson(
    await rpc.api.edgewarden["organization-invitations"].preview.$post({
      json: { memberId, token },
    }),
  )) as { organizationId: string; organizationName: string; email: string };
}

export async function acceptOrganizationInvitationApi(
  orgId: string,
  memberId: string,
  token: string,
) {
  rpcVoid(
    await nativeMembers[":memberId"].accept.$post({
      param: { orgId, memberId },
      json: { token },
    }),
  );
}

export async function listOrganizationsApi() {
  return (await rpcJson(
    await rpc.api.organizations.$get(),
  )) as ApiList<OrganizationSummary>;
}

export async function createOrganizationApi(payload: {
  name: string;
  collectionName: string;
  key: string;
  publicKey: string;
  encryptedPrivateKey: string;
}) {
  return rpcJson(await rpc.api.organizations.$post({ json: payload }));
}

export async function updateOrganizationApi(orgId: string, name: string) {
  return rpcJson(
    await rpc.api.organizations[":orgId"].$put({
      param: { orgId },
      json: { name },
    }),
  );
}

export async function deleteOrganizationApi(
  orgId: string,
  masterPasswordHash: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.organizations[":orgId"].$delete({
      param: { orgId },
      json: { masterPasswordHash },
    }),
  );
}

export async function leaveOrganizationApi(orgId: string): Promise<void> {
  rpcVoid(
    await rpc.api.organizations[":orgId"].leave.$post({ param: { orgId } }),
  );
}

export async function getOrganizationInviteeApi(orgId: string, email: string) {
  return (await rpcJson(
    await rpc.api.edgewarden.organizations[":orgId"].invitee.$get({
      param: { orgId },
      query: { email },
    }),
  )) as OrganizationInvitee;
}

export async function listOrganizationMembersApi(orgId: string) {
  return (await rpcJson(
    await rpc.api.edgewarden.organizations[":orgId"].members.$get({
      param: { orgId },
    }),
  )) as ApiList<OrganizationMember>;
}

export async function inviteOrganizationMemberApi(
  orgId: string,
  payload: {
    email: string;
    role: "admin" | "manager" | "member";
    accessAll: boolean;
    collections: Array<{
      id: string;
      readOnly: boolean;
      hidePasswords: boolean;
    }>;
    key: string;
  },
) {
  return rpcJson(
    await rpc.api.edgewarden.organizations[":orgId"].members.$post({
      param: { orgId },
      json: payload,
    }),
  );
}

export async function updateOrganizationMemberApi(
  orgId: string,
  memberId: string,
  payload: {
    role: "admin" | "manager" | "member";
    accessAll: boolean;
    collections: Array<{
      id: string;
      readOnly: boolean;
      hidePasswords: boolean;
    }>;
  },
) {
  return rpcJson(
    await rpc.api.edgewarden.organizations[":orgId"].members[":memberId"].$put({
      param: { orgId, memberId },
      json: payload,
    }),
  );
}

export async function removeOrganizationMemberApi(
  orgId: string,
  memberId: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.edgewarden.organizations[":orgId"].members[
      ":memberId"
    ].$delete({
      param: { orgId, memberId },
    }),
  );
}

export async function listOrganizationCollectionsApi(orgId: string) {
  return (await rpcJson(
    await rpc.api.organizations[":orgId"].collections.$get({
      param: { orgId },
    }),
  )) as ApiList<OrganizationCollection>;
}

export async function createOrganizationCollectionApi(
  orgId: string,
  name: string,
) {
  return rpcJson(
    await rpc.api.organizations[":orgId"].collections.$post({
      param: { orgId },
      json: { name },
    }),
  );
}

export async function updateOrganizationCollectionApi(
  orgId: string,
  collectionId: string,
  name: string,
) {
  return rpcJson(
    await rpc.api.organizations[":orgId"].collections[":collectionId"].$put({
      param: { orgId, collectionId },
      json: { name },
    }),
  );
}

export async function deleteOrganizationCollectionApi(
  orgId: string,
  collectionId: string,
): Promise<void> {
  rpcVoid(
    await rpc.api.organizations[":orgId"].collections[":collectionId"].$delete({
      param: { orgId, collectionId },
    }),
  );
}
