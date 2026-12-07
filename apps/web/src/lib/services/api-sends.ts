import * as m from "#lib/paraglide/messages.js";
import type { InferRequestType } from "hono/client";
import { ApiError, rpc, rpcJson, rpcVoid } from "./rpc";
import type {
  FileSendUpload,
  OwnedSend,
  PublicSend,
  SendMutationPayload,
  SendUpdatePayload,
} from "./send-types";

type CreateFileSendPayload = InferRequestType<
  typeof rpc.api.sends.file.v2.$post
>["json"];
type UpdateSendPayload = InferRequestType<
  (typeof rpc.api.sends)[":id"]["$put"]
>["json"];

export async function fetchSendApi(id: string): Promise<OwnedSend> {
  return rpcJson(
    await rpc.api.sends[":id"].$get({ param: { id } }),
  ) as Promise<OwnedSend>;
}
/**
 * 11. Create a send
 */
export async function createSendApi(payload: SendMutationPayload) {
  const response = await rpc.api.sends.$post({
    json: payload as InferRequestType<typeof rpc.api.sends.$post>["json"],
  });
  return (await rpcJson(response)) as OwnedSend;
}
/**
 * 12. Create a file send v2
 */
export async function createFileSendApi(payload: SendMutationPayload) {
  const response = await rpc.api.sends.file.v2.$post({
    json: payload as CreateFileSendPayload,
  });
  return (await rpcJson(response)) as FileSendUpload;
}

/**
 * 13. Update a send
 */
export async function updateSendApi(id: string, payload: SendUpdatePayload) {
  const response = await rpc.api.sends[":id"].$put({
    param: { id },
    json: payload as UpdateSendPayload,
  });
  return (await rpcJson(response)) as OwnedSend;
}

/**
 * 14. Delete a send
 */
export async function deleteSendApi(id: string): Promise<void> {
  rpcVoid(await rpc.api.sends[":id"].$delete({ param: { id } }));
}

export async function deleteSendsApi(ids: string[]): Promise<void> {
  rpcVoid(await rpc.api.edgewarden.sends.delete.$post({ json: { ids } }));
}

export class SendPasswordChallenge extends ApiError {
  constructor(message: string, payload: unknown) {
    super(message, 401, payload);
    this.name = "SendPasswordChallenge";
  }
}

export class SendEmailChallenge extends ApiError {
  constructor(
    public readonly requiresCode: boolean,
    message: string,
    payload: unknown,
  ) {
    super(message, 400, payload);
    this.name = "SendEmailChallenge";
  }
}

/**
 * 16. Access a send publicly
 */
export async function accessSendPublicApi(
  accessId: string,
  payload?: { passwordHash?: string; email?: string; otp?: string },
): Promise<{ send: PublicSend; accessToken: string }> {
  const tokenResponse = await fetch("/identity/connect/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "send_access",
      client_id: "send",
      scope: "api.send.access",
      send_id: accessId,
      ...(payload?.passwordHash
        ? { password_hash_b64: payload.passwordHash }
        : {}),
      ...(payload?.email ? { email: payload.email } : {}),
      ...(payload?.otp ? { otp: payload.otp } : {}),
    }),
  });
  const tokenPayload = (await tokenResponse.json().catch(() => null)) as {
    access_token?: string;
    error_description?: string;
    send_access_error_type?: string;
  } | null;
  if (!tokenResponse.ok || !tokenPayload?.access_token) {
    const code = tokenPayload?.send_access_error_type;
    const message =
      tokenPayload?.error_description || m.ui_unable_to_verify_send_access();
    if (
      code === "password_hash_b64_required" ||
      code === "password_hash_b64_invalid"
    ) {
      throw new SendPasswordChallenge(message, tokenPayload);
    }
    if (code === "email_required" || code === "email_and_otp_required") {
      throw new SendEmailChallenge(
        code === "email_and_otp_required",
        message,
        tokenPayload,
      );
    }
    throw new ApiError(
      code === "send_id_invalid"
        ? m.ui_unable_to_retrieve_this_send_it_may_have_expired_been_disabled_or_no_longer_exis()
        : message,
      tokenResponse.status,
      tokenPayload,
    );
  }

  const response = await fetch("/api/sends/access", {
    method: "POST",
    headers: { authorization: `Bearer ${tokenPayload.access_token}` },
  });
  if (!response.ok) {
    throw new ApiError(m.ui_unable_to_read_send(), response.status, null);
  }
  return {
    send: (await response.json()) as PublicSend,
    accessToken: tokenPayload.access_token,
  };
}

export async function requestSendFileDownloadApi(
  accessToken: string,
  fileId: string,
): Promise<{ url: string }> {
  const response = await fetch(`/api/sends/access/file/${fileId}`, {
    method: "POST",
    headers: { authorization: `Bearer ${accessToken}` },
  });
  if (!response.ok) {
    throw new ApiError(
      m.ui_unable_to_retrieve_file_download_url(),
      response.status,
      null,
    );
  }
  return response.json() as Promise<{ url: string }>;
}
