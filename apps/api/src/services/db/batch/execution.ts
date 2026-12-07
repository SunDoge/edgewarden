import type { D1Dialect, EdgewardenBatchQuery } from "../d1-dialect";

export async function executeBatch(
  dialect: D1Dialect,
  queries: readonly EdgewardenBatchQuery[],
): Promise<void> {
  if (queries.length === 0) return;
  await dialect.batch([...queries]);
}

// Each row has the same columns. Pack them below D1's 100 bindings per
// statement so all statements can be sent in a single transactional batch.
export function insertChunks<Row extends Record<string, unknown>>(
  rows: Row[],
  insert: (batch: Row[]) => EdgewardenBatchQuery,
): EdgewardenBatchQuery[] {
  if (!rows.length) return [];
  const columnCount = Object.keys(rows[0]).length;
  if (columnCount < 1 || columnCount > 100)
    throw new RangeError("D1 bulk inserts require between 1 and 100 columns");
  const size = Math.floor(100 / columnCount);
  const queries: EdgewardenBatchQuery[] = [];
  for (let index = 0; index < rows.length; index += size) {
    queries.push(insert(rows.slice(index, index + size)));
  }
  return queries;
}
