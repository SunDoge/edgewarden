import type { Kysely } from "kysely";
import type { DB } from "../types/db";
import {
  constantTimeCredentialEqual,
  hashCredential,
} from "./credential-protection";
import { getAuthRequestById, isAuthRequestExpired } from "./db/auth-requests";

export async function approvedLoginRequest(
  db: Kysely<DB>,
  userId: string,
  id: string,
  accessCode: string,
) {
  const request = await getAuthRequestById(db, id);
  return request &&
    request.user_id === userId &&
    request.type === 0 &&
    request.approved === 1 &&
    request.response_date &&
    !request.authentication_date &&
    !isAuthRequestExpired(request) &&
    constantTimeCredentialEqual(
      request.access_code_hash,
      await hashCredential(accessCode),
    )
    ? request
    : null;
}
