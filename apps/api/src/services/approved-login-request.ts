import type { Kysely } from "kysely";
import type { DB } from "../types/db";
import {
  constantTimeCredentialEqual,
  hashCredential,
} from "./credential-protection";
import { unconsumedApprovedLoginRequestQuery } from "./db/auth-requests";

export async function approvedLoginRequest(
  db: Kysely<DB>,
  userId: string,
  id: string,
  accessCode: string,
) {
  const request = await unconsumedApprovedLoginRequestQuery(db, userId, id)
    .selectAll()
    .executeTakeFirst();
  return request &&
    constantTimeCredentialEqual(
      request.access_code_hash,
      await hashCredential(accessCode),
    )
    ? request
    : null;
}
