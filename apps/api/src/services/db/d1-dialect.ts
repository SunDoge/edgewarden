import {
  batch,
  type BatchQuery,
  D1Dialect as KyselyD1Dialect,
} from "@sundoge/kysely-d1";
import { CompiledQuery, type Driver, type QueryResult } from "kysely";

export type EdgewardenBatchQuery = BatchQuery | CompiledQuery;

type QueryOutput<Query> =
  Query extends BatchQuery<infer Output>
    ? Output
    : Query extends CompiledQuery<infer Output>
      ? Output
      : never;

type EdgewardenBatchResult<Queries extends readonly EdgewardenBatchQuery[]> = {
  -readonly [Index in keyof Queries]: QueryResult<QueryOutput<Queries[Index]>>;
};

function isCompiledQuery(query: EdgewardenBatchQuery): query is CompiledQuery {
  return "sql" in query && "parameters" in query;
}

function queryMayWrite(query: CompiledQuery) {
  return (
    query.query.kind !== "SelectQueryNode" &&
    !/^\s*(?:SELECT|EXPLAIN)\b/i.test(query.sql)
  );
}

export function isAccountKeyWriteConflict(error: unknown) {
  return (
    error instanceof Error &&
    error.message.includes("account key changed before write")
  );
}

/**
 * Bind the standalone upstream batch helper to the request's D1 database.
 * Standard queries stay as builders; only Kysely raw SQL, which requires an
 * executor to compile, may arrive in its already-compiled representation.
 */
export class D1Dialect extends KyselyD1Dialect {
  readonly #database: D1Database;
  #accountKeyGuard?: CompiledQuery;

  constructor(database: D1Database) {
    super({ database });
    this.#database = database;
  }

  guardAccountKeyWrites(
    userId: string,
    keyId: string | null,
    stamp: string | null,
    rotationId: string | null,
  ) {
    this.#accountKeyGuard = CompiledQuery.raw(
      "INSERT INTO account_key_write_guard (user_id, expected_key_id, expected_stamp, expected_rotation_id) VALUES (?, ?, ?, ?)",
      [userId, keyId, stamp, rotationId],
    );
  }

  override createDriver(): Driver {
    const driver = super.createDriver();
    const acquire = driver.acquireConnection.bind(driver);
    driver.acquireConnection = async () => {
      const connection = await acquire();
      const execute = connection.executeQuery.bind(connection);
      connection.executeQuery = async <Row>(
        query: CompiledQuery,
      ): Promise<QueryResult<Row>> => {
        if (!this.#accountKeyGuard || !queryMayWrite(query))
          return execute<Row>(query);
        const [result] = await this.batch([query]);
        return result as QueryResult<Row>;
      };
      return connection;
    };
    return driver;
  }

  async batch<const Queries extends readonly EdgewardenBatchQuery[]>(
    queries: Queries,
  ): Promise<EdgewardenBatchResult<Queries>> {
    const compiled = queries.map((query) =>
      isCompiledQuery(query) ? query : query.compile(),
    );
    const guarded = this.#accountKeyGuard && compiled.some(queryMayWrite);
    if (guarded) compiled.unshift(this.#accountKeyGuard!);
    const results = await batch(
      this.#database,
      compiled.map((query) => ({
        compile: () => query,
        execute: async () => [],
      })),
    );
    return results.slice(guarded ? 1 : 0) as EdgewardenBatchResult<Queries>;
  }
}
