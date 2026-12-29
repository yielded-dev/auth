import type { LifecycleHooks } from "@yielded/auth/Hooks";
import type { SessionCleanup } from "@yielded/auth/Sessions";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as SqlClient from "effect/sql/SqlClient";

import type { SessionCleanupMapping } from "./models/session-model";
import type { NativeSqlTables } from "./native-sql-table";
import { sessionUnavailable } from "./session-native-state";
import { exactSqlText } from "./sql-change";
import { cleanupSqlRows, type SqlCleanupTable } from "./sql-cleanup";
import { makeSqlCommitExecutor, SqlBatchCommit } from "./sql-commit";
import type { AnyTableModel, SqlExpression } from "./table-model";

const emptyBoundedTables: ReadonlySet<object> = new Set();

/** Acquired only by managed composition after checking the physical SQLite
 * tables. Kept internal so explicit mappings cannot opt into this assumption. */
export const ManagedSqliteSessionCleanup = Context.Reference<ReadonlySet<object>>(
  "@yielded/auth-persistence/ManagedSqliteSessionCleanup",
  { defaultValue: () => emptyBoundedTables },
);

export const makeNativeSessionCleanupServices = Effect.fnUntraced(function* (
  tables: NativeSqlTables,
  mapping: SessionCleanupMapping<
    AnyTableModel,
    AnyTableModel,
    unknown,
    unknown,
    SqlExpression,
    AnyTableModel
  >,
): Effect.fn.Return<
  { readonly sessionCleanup: SessionCleanup },
  never,
  SqlClient.SqlClient | LifecycleHooks | SqlBatchCommit
> {
  const batch = yield* SqlBatchCommit;
  const boundedTables = yield* ManagedSqliteSessionCleanup;

  const sql = (yield* SqlClient.SqlClient).withoutTransforms();
  const executor = yield* makeSqlCommitExecutor(sessionUnavailable);
  const now = tables.expression(mapping.clock.engineNowMillis);
  const candidates: SqlCleanupTable[] = [];

  if (mapping.pending !== undefined) {
    const p = mapping.pending,
      table = tables(p.table);

    candidates.push({
      table,
      keys: [p.digest],
      ...(boundedTables.has(p.table) ? { selectedKeysOwnDeletion: true as const } : {}),
      due: sql`${exactSqlText(sql, table.column(p.moduleId), table.value(p.moduleId, mapping.moduleId))} and ${tables.expression(mapping.clock.toMillis(table.column(p.expiresAt)))} <= ${now}`,
      order: [table.column(p.expiresAt), table.column(p.digest)],
    });
  }
  if (mapping.session !== undefined) {
    const s = mapping.session,
      table = tables(s.table);

    candidates.push({
      table,
      keys: [s.digest],
      ...(boundedTables.has(s.table) ? { selectedKeysOwnDeletion: true as const } : {}),
      due: sql`${tables.expression(mapping.clock.toMillis(table.column(s.expiresAt)))} <= ${now}`,
      order: [table.column(s.expiresAt), table.column(s.digest)],
    });
  }
  if (mapping.tombstone !== undefined) {
    const t = mapping.tombstone,
      table = tables(t.table);

    candidates.push({
      table,
      keys: [t.moduleId, t.subjectId, t.sessionId],
      due: sql`${exactSqlText(sql, table.column(t.moduleId), table.value(t.moduleId, mapping.moduleId))} and ${tables.expression(mapping.clock.toMillis(table.column(t.absoluteExpiresAt)))} <= ${now}`,
      order: [table.column(t.absoluteExpiresAt), table.column(t.sessionId)],
    });
  }

  return {
    sessionCleanup: {
      cleanup: ({ limit }) => {
        if (candidates.length === 0)
          return executor.read(Effect.succeed({ removed: 0, hasMore: false }));
        const work = cleanupSqlRows(candidates, limit, batch !== undefined);

        return batch === undefined
          ? executor.run(work, candidates.length > 1 ? "transaction" : "statement")
          : executor.batch(work).pipe(Effect.provideService(SqlBatchCommit, batch));
      },
    },
  };
});
