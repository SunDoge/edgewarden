import { type Expression, type Kysely, sql } from "kysely";
import type { DB } from "../../../types/db";

export function conditionalFolderRevisionQuery(
  db: Kysely<DB>,
  userId: string,
  mutationToken: string,
  timestamp: number,
  activeSession: Expression<boolean>,
) {
  return sql`
		INSERT INTO user_revisions (user_id, revision_date)
		SELECT ${userId}, CASE WHEN ${activeSession} THEN ${timestamp} ELSE NULL END
		WHERE EXISTS (
			SELECT 1 FROM folders
			WHERE user_id = ${userId}
			  AND mutation_token = ${mutationToken}
		)
		ON CONFLICT(user_id) DO UPDATE SET revision_date = MAX(
			user_revisions.revision_date + 1,
			excluded.revision_date
		)
	`.compile(db);
}
