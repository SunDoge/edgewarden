import type { CipherResponse } from "@edgewarden/shared";
import { downloadAttachmentBytes } from "./api-vault";
import type { prepareEmergencyAccessPassword } from "./emergency-access-crypto";
import { rpc, rpcJson, rpcVoid } from "./rpc";

export interface EmergencyAccessEntry {
  id: string;
  status: 0 | 1 | 2 | 3 | 4;
  type: 0 | 1;
  waitTimeDays: number;
  recoveryInitiatedDate: string | null;
  grantorId?: string;
  granteeId?: string | null;
  email: string;
  name: string | null;
}

export interface EmergencyAccessList {
  data: EmergencyAccessEntry[];
}

export const listTrustedEmergencyContactsApi = async () =>
  rpcJson(
    await rpc.api["emergency-access"].trusted.$get(),
  ) as Promise<EmergencyAccessList>;
export const listGrantedEmergencyAccessApi = async () =>
  rpcJson(
    await rpc.api["emergency-access"].granted.$get(),
  ) as Promise<EmergencyAccessList>;

export async function inviteEmergencyContactApi(
  email: string,
  type: 0 | 1,
  waitTimeDays: number,
) {
  rpcVoid(
    await rpc.api["emergency-access"].invite.$post({
      json: { email, type, waitTimeDays },
    }),
  );
}
export async function confirmEmergencyContactApi(id: string, key: string) {
  return rpcJson(
    await rpc.api["emergency-access"][":id"].confirm.$post({
      param: { id },
      json: { key },
    }),
  );
}
export async function updateEmergencyContactApi(
  id: string,
  type: 0 | 1,
  waitTimeDays: number,
) {
  rpcVoid(
    await rpc.api["emergency-access"][":id"].$put({
      param: { id },
      json: { type, waitTimeDays },
    }),
  );
}
export async function acceptEmergencyInvitationApi(id: string, token: string) {
  rpcVoid(
    await rpc.api["emergency-access"][":id"].accept.$post({
      param: { id },
      json: { token },
    }),
  );
}
export async function resendEmergencyInvitationApi(id: string) {
  rpcVoid(
    await rpc.api["emergency-access"][":id"].reinvite.$post({ param: { id } }),
  );
}
export async function initiateEmergencyAccessApi(id: string) {
  return rpcJson(
    await rpc.api["emergency-access"][":id"].initiate.$post({ param: { id } }),
  );
}
export async function approveEmergencyAccessApi(id: string) {
  return rpcJson(
    await rpc.api["emergency-access"][":id"].approve.$post({ param: { id } }),
  );
}
export async function rejectEmergencyAccessApi(id: string) {
  return rpcJson(
    await rpc.api["emergency-access"][":id"].reject.$post({ param: { id } }),
  );
}
export async function deleteEmergencyAccessApi(id: string) {
  rpcVoid(await rpc.api["emergency-access"][":id"].$delete({ param: { id } }));
}
export async function getUserPublicKeyApi(userId: string) {
  return rpcJson(
    await rpc.api.users[":userId"]["public-key"].$get({ param: { userId } }),
  ) as Promise<{ publicKey: string }>;
}
export async function viewEmergencyAccessApi(id: string) {
  return rpcJson(
    await rpc.api["emergency-access"][":id"].view.$post({ param: { id } }),
  ) as Promise<{
    ciphers: CipherResponse[];
    keyEncrypted: string;
  }>;
}

export async function downloadEmergencyAttachmentApi(
  id: string,
  cipherId: string,
  attachmentId: string,
) {
  return downloadAttachmentBytes(
    await rpc.api["emergency-access"][":id"][":cipherId"].attachment[
      ":attachmentId"
    ].$get({ param: { id, cipherId, attachmentId } }),
  );
}
export async function takeoverEmergencyAccessApi(id: string) {
  return rpcJson(
    await rpc.api["emergency-access"][":id"].takeover.$post({ param: { id } }),
  ) as Promise<{
    kdf: 0 | 1;
    kdfIterations: number;
    kdfMemory: number | null;
    kdfParallelism: number | null;
    keyEncrypted: string;
    salt: string;
  }>;
}
export async function setEmergencyAccessPasswordApi(
  id: string,
  passwordData: Awaited<ReturnType<typeof prepareEmergencyAccessPassword>>,
) {
  rpcVoid(
    await rpc.api["emergency-access"][":id"].password.$post({
      param: { id },
      json: passwordData,
    }),
  );
}
