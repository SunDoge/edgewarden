import { type Kysely, sql } from "kysely";
import type { DB } from "../../../types/db";
import { sessionIdentityQuery, type SessionIdentity } from "../../auth";

export function sendMutationRevisionQuery(
  db: Kysely<DB>,
  args: {
    session: SessionIdentity;
    ids: readonly string[];
    timestamp: number;
    scope: "active" | "unclaimed";
  },
) {
  const { session, ids, timestamp, scope } = args;
  const activeSession = sessionIdentityQuery(db, session).select("id");
  const match =
    scope === "active"
      ? sql<boolean>`deletion_date > ${timestamp}`
      : sql<boolean>`purge_token IS NULL`;
  // Abort the batch on a revoked session only when a Send matches the mutation.
  return sql`
		INSERT INTO user_revisions (user_id, revision_date)
		SELECT user_id, CASE WHEN EXISTS ${activeSession} THEN ${timestamp} ELSE NULL END
		FROM sends
		WHERE user_id = ${session.sub}
		  AND id IN (SELECT value FROM json_each(${JSON.stringify(ids)}))
		  AND ${match}
		GROUP BY user_id
		ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
			user_revisions.revision_date + 1,
			excluded.revision_date
		)
	`.compile(db);
}
