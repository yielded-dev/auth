import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as D1Client from "@effect/sql-d1/D1Client";
import * as PgliteClient from "@effect/sql-pglite/PgliteClient";
import * as SqliteClient from "@effect/sql-sqlite-node/SqliteClient";
import { it } from "@effect/vitest";
import { Auth, Hooks, OAuth, Operations, Sessions } from "@yielded/auth";
import type { PersistenceApi } from "@yielded/auth-persistence/Adapter";
import { SubjectId, TokenDigest } from "@yielded/auth/Schema";
import { getTableColumns, getTableName, is, sql as drizzleSql, type SQL } from "drizzle-orm";
import * as Pg from "drizzle-orm/pg-core";
import * as Sqlite from "drizzle-orm/sqlite-core";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import * as SqlClient from "effect/sql/SqlClient";
import type * as SqlError from "effect/sql/SqlError";
import { expect } from "vite-plus/test";

import { AuthPersistence as D1Persistence } from "../src/D1";
import { AuthPersistence as PglitePersistence } from "../src/Pglite";
import {
  AuthPersistence as SqlitePersistence,
  databaseLayer as sqliteDatabaseLayer,
  makeSessionCleanupServices as makeSqliteSessionCleanupServices,
} from "../src/SqliteNode";
import { makeD1Transport } from "./fixtures/proof-sqlite";

const Claims = Schema.Struct({ displayName: Schema.String });

const CleanupApp = Auth.make("test/session-cleanup", {
  claims: Claims,
  sessions: Sessions.stateful({ maxAge: "1 hour", idleTimeout: "30 minutes" }),
  strategies: { oauth: OAuth.make({ namespace: "test/oauth" }) },
  defaultStrategy: "oauth",
});

const requirement = Sessions.AuthenticationRequirement.make({
  alternatives: [
    {
      factors: ["possession"],
      minimumCredentials: 1,
      userVerified: false,
      phishingResistant: false,
    },
  ],
  maximumAgeMillis: 300_000,
});

const sqliteSubjects = Sqlite.sqliteTable("cleanup_members", {
  id: Sqlite.text().primaryKey(),
  active: Sqlite.integer({ mode: "boolean" }).notNull(),
  revision: Sqlite.text().notNull(),
});

const pgSubjects = Pg.pgTable("cleanup_members", {
  id: Pg.text().primaryKey(),
  active: Pg.boolean().notNull(),
  revision: Pg.text().notNull(),
});

type ManagedTable = Sqlite.SQLiteTable | Pg.PgTable;

const quote = (name: string) => '"' + name.replaceAll('"', '""') + '"';

const migrate = Effect.fnUntraced(function* (
  tables: ReadonlyArray<ManagedTable>,
): Effect.fn.Return<void, SqlError.SqlError, SqlClient.SqlClient> {
  const client = yield* SqlClient.SqlClient;

  for (const table of tables) {
    const config = is(table, Sqlite.SQLiteTable)
      ? Sqlite.getTableConfig(table)
      : Pg.getTableConfig(table);

    const columns = config.columns.map(
      (column) =>
        `${quote(column.name)} ${column.getSQLType()}${column.notNull ? " not null" : ""}${column.primary ? " primary key" : ""}`,
    );

    const uniques: string[] = [];
    const nonUniques: { readonly name: string; readonly columns: ReadonlyArray<string> }[] = [];

    for (const index of config.indexes) {
      const names = index.config.columns.map((column) => {
        if (!is(column, Sqlite.SQLiteColumn) && !is(column, Pg.IndexedColumn))
          throw new Error("Fixture requires plain-column indexes");

        return quote(column.name);
      });

      if (index.config.unique) uniques.push(`unique (${names.join(", ")})`);
      else {
        if (index.config.name === undefined) throw new Error("Fixture requires named indexes");
        nonUniques.push({ name: index.config.name, columns: names });
      }
    }

    yield* client.unsafe(
      `create table ${quote(config.name)} (${[...columns, ...uniques].join(", ")})`,
    );

    for (const index of nonUniques)
      yield* client.unsafe(
        `create index ${quote(index.name)} on ${quote(config.name)} (${index.columns.join(", ")})`,
      );
  }
});

const sessionIndexes = (table: ManagedTable) => {
  const config = is(table, Sqlite.SQLiteTable)
    ? Sqlite.getTableConfig(table)
    : Pg.getTableConfig(table);

  return config.indexes
    .filter((index) => !index.config.unique)
    .map((index) =>
      index.config.columns.map((column) => {
        if (!is(column, Sqlite.SQLiteColumn) && !is(column, Pg.IndexedColumn))
          throw new Error("Expected plain column");

        return column.name;
      }),
    );
};

function managed<T extends ManagedTable, R>(
  api: PersistenceApi<T, R>,
  database: Layer.Layer<R | SqlClient.SqlClient, SqlError.SqlError>,
  subjects: T,
) {
  const persistence = api.make(CleanupApp);

  const storage = persistence.managed({
    prefix: "cleanup_auth",
    subjects: {
      table: subjects,
      id: "id",
      status: "active",
      activeValue: true,
      securityRevision: "revision",
      idCodec: SubjectId,
      requirements: () => Effect.succeed(requirement),
    },
  });

  return {
    subjects,
    schema: storage.schema,
    layer: Layer.merge(
      persistence.layer.pipe(Layer.provide(persistence.Config.layer(storage))),
      Layer.effect(SqlClient.SqlClient, SqlClient.SqlClient),
    ).pipe(Layer.provide(database)),
  };
}

const token = (fill: string) => TokenDigest.make(fill.repeat(43));
const credentialVersion = (fill: string) => Sessions.SessionCredentialVersion.make(fill.repeat(43));

const establishSession = Effect.fnUntraced(function* (
  persistence: Sessions.StatefulSessionPersistence<typeof Claims.Type>,
  authority: Sessions.AuthenticationAuthority["Service"],
  now: DateTime.Utc,
  digest: TokenDigest,
  version: Sessions.SessionCredentialVersion,
  expiresAt: DateTime.Utc,
  absoluteExpiresAt: DateTime.Utc,
) {
  const subjectId = SubjectId.make("member-1");
  const captured = yield* authority.capture(subjectId, ["cred-1"]);

  const evidence = Sessions.AuthenticationEvidence.make({
    revision: captured.revision,
    flowId: Sessions.AuthenticationFlowId.make(`flow-${digest}`),
    bindingDigest: digest,
    proofs: [
      {
        method: "oauth",
        credentialId: "cred-1",
        factors: ["possession"],
        userVerified: false,
        phishingResistant: false,
        verifiedAt: now,
      },
    ],
  });

  const receipt = yield* persistence.establish(
    {
      session: {
        subjectId,
        securityRevision: captured.revision.securityRevision,
        assurance: Operations.AuthenticationAssurance.make({
          method: "oauth",
          factors: ["possession"],
          authenticatedAt: now,
        }),
        issuedAt: now,
        expiresAt,
        absoluteExpiresAt,
        claims: { displayName: "Ada" },
        digest,
        provenance: { evidence },
        credentialVersion: version,
      },
      evidence,
      now,
    },
    (record, journal) => journal.prepare(record),
  );

  return yield* receipt.read;
});

const insertRow = Effect.fnUntraced(function* (
  table: ManagedTable,
  row: Readonly<Record<string, string | number | boolean>>,
): Effect.fn.Return<void, SqlError.SqlError, SqlClient.SqlClient> {
  const client = yield* SqlClient.SqlClient;
  const columns = getTableColumns(table);

  const values = Object.fromEntries(
    Object.entries(row).map(([key, value]) => {
      const column = columns[key];

      if (column === undefined) throw new Error(`Missing managed column ${key}`);

      return [column.name, column.mapToDriverValue(value)];
    }),
  );

  yield* client`insert into ${client(getTableName(table))} ${client.insert(values)}`;
});

const insertPendingRow = Effect.fnUntraced(function* (
  table: ManagedTable,
  row: {
    readonly moduleId: string;
    readonly digest: string;
    readonly expiresAtMillis: number;
  },
) {
  yield* insertRow(table, {
    moduleId: row.moduleId,
    kind: "Login",
    digest: row.digest,
    version: "v1",
    flowId: `flow-${row.digest}`,
    subjectId: "member-1",
    bindingDigest: `binding-${row.digest}`,
    snapshot: "{}",
    expiresAt: row.expiresAtMillis,
    attemptLimit: 5,
    failedAttempts: 0,
    consumed: false,
  });
});

// https://github.com/yielded-dev/auth/issues/353: sessions.cleanup must delete
// expired stateful sessions under the shared limit and index expires_at in the
// managed layout alongside pending rows.
it.live.each(["sqlite", "d1", "pglite"] as const)(
  "%s managed sessions.cleanup removes expired stateful sessions under the shared limit",
  (backend) =>
    Effect.gen(function* () {
      let batches = 0;
      const sqlite = SqliteClient.layer({ filename: ":memory:" });

      const d1 = Layer.effectContext(
        makeD1Transport(
          Effect.sync(() => {
            batches++;
          }),
        ).pipe(
          Effect.map((client) =>
            Context.make(D1Client.D1Client, client).pipe(Context.add(SqlClient.SqlClient, client)),
          ),
        ),
      ).pipe(Layer.provide(sqlite));

      const config =
        backend === "pglite"
          ? managed(PglitePersistence, PgliteClient.layer({}), pgSubjects)
          : backend === "d1"
            ? managed(D1Persistence, d1, sqliteSubjects)
            : managed(SqlitePersistence, sqlite, sqliteSubjects);

      expect(sessionIndexes(config.schema.sessions)).toEqual([
        ["subject_id", "security_revision", "session_id"],
        ["expires_at", "digest"],
      ]);

      const context = yield* Layer.build(config.layer.pipe(Layer.provideMerge(NodeCrypto.layer)));
      const sql = Context.get(context, SqlClient.SqlClient);

      yield* migrate([config.subjects, ...Object.values(config.schema)]).pipe(
        Effect.provide(context),
      );

      const sessionsTable = getTableName(config.schema.sessions);
      const pendingTable = getTableName(config.schema.pending);

      yield* insertRow(config.subjects, { id: "member-1", active: true, revision: "rev-1" }).pipe(
        Effect.provide(context),
      );
      yield* insertRow(config.schema.credentials, {
        credentialId: "cred-1",
        subjectId: "member-1",
        revision: "cred-v1",
        active: true,
      }).pipe(Effect.provide(context));

      const stateful = Context.get(context, CleanupApp.sessions.StatefulSessionPersistence);
      const authority = Context.get(context, Sessions.AuthenticationAuthority);
      const now = yield* DateTime.now;
      const nowMillis = DateTime.toEpochMillis(now);

      const expiredDigest = token("A");
      const idleExpiredDigest = token("B");
      const liveDigest = token("C");

      const futureIdle = DateTime.makeUnsafe(nowMillis + 600_000);
      const futureAbs = DateTime.makeUnsafe(nowMillis + 1_200_000);

      yield* establishSession(
        stateful,
        authority,
        now,
        expiredDigest,
        credentialVersion("1"),
        futureIdle,
        futureAbs,
      );
      yield* establishSession(
        stateful,
        authority,
        now,
        idleExpiredDigest,
        credentialVersion("2"),
        futureIdle,
        futureAbs,
      );
      yield* establishSession(
        stateful,
        authority,
        now,
        liveDigest,
        credentialVersion("3"),
        futureIdle,
        futureAbs,
      );

      // Expire one session past both bounds and one past only idle expiry.
      yield* sql`update ${sql(sessionsTable)} set expires_at = ${nowMillis - 20_000}, absolute_expires_at = ${nowMillis - 10_000} where digest = ${expiredDigest}`;
      yield* sql`update ${sql(sessionsTable)} set expires_at = ${nowMillis - 5_000} where digest = ${idleExpiredDigest}`;

      yield* insertPendingRow(config.schema.pending, {
        moduleId: CleanupApp.sessions.moduleId,
        digest: "pending-expired-own",
        expiresAtMillis: nowMillis - 30_000,
      }).pipe(Effect.provide(context));
      yield* insertPendingRow(config.schema.pending, {
        moduleId: "other/module",
        digest: "pending-expired-other",
        expiresAtMillis: nowMillis - 30_000,
      }).pipe(Effect.provide(context));
      yield* insertPendingRow(config.schema.pending, {
        moduleId: CleanupApp.sessions.moduleId,
        digest: "pending-live-own",
        expiresAtMillis: nowMillis + 60_000,
      }).pipe(Effect.provide(context));

      // First batch hits the shared limit across expired pending and oldest expired session rows.
      const first = yield* CleanupApp.sessions.cleanup({ limit: 2 }).pipe(Effect.provide(context));

      expect(first).toEqual({ removed: 2, hasMore: true });

      const afterFirst = yield* sql`select digest from ${sql(sessionsTable)} order by digest`;

      expect(afterFirst).toEqual([{ digest: idleExpiredDigest }, { digest: liveDigest }]);

      const second = yield* CleanupApp.sessions
        .cleanup({ limit: 10 })
        .pipe(Effect.provide(context));

      expect(second).toEqual({ removed: 1, hasMore: false });

      const remainingSessions =
        yield* sql`select digest from ${sql(sessionsTable)} order by digest`;

      expect(remainingSessions).toEqual([{ digest: liveDigest }]);

      const remainingPending = yield* sql`select digest from ${sql(pendingTable)} order by digest`;

      expect(remainingPending).toEqual([
        { digest: "pending-expired-other" },
        { digest: "pending-live-own" },
      ]);

      // Live session remains valid after cleanup.
      const verified = yield* stateful.verify({ digest: liveDigest, now });

      expect(verified.digest).toBe(liveDigest);

      if (backend === "d1") expect(batches).toBeGreaterThan(0);
    }),
  { timeout: 30_000 },
);

// https://github.com/yielded-dev/auth/issues/353: explicit SessionCleanupMapping
// accepts an optional stateful session table and deletes only expired rows.
it.live("explicit makeSessionCleanupServices cleans mapped stateful sessions when provided", () =>
  Effect.gen(function* () {
    const explicitSessions = Sqlite.sqliteTable("explicit_sessions", {
      sessionId: Sqlite.text("session_id").primaryKey(),
      digest: Sqlite.text("digest").notNull().unique(),
      expiresAt: Sqlite.integer("expires_at").notNull(),
    });

    const sql = yield* SqlClient.SqlClient;

    yield* sql`create table explicit_sessions (session_id text primary key, digest text not null unique, expires_at integer not null)`;

    const nowMillis = DateTime.toEpochMillis(yield* DateTime.now);

    yield* sql`insert into explicit_sessions values ('s-expired', 'd-expired', ${nowMillis - 10_000})`;
    yield* sql`insert into explicit_sessions values ('s-live', 'd-live', ${nowMillis + 60_000})`;

    const { sessionCleanup } = yield* makeSqliteSessionCleanupServices({
      moduleId: CleanupApp.sessions.moduleId,
      clock: {
        engineNowMillis: drizzleSql`cast(unixepoch('subsec') * 1000 as integer)`,
        toMillis: (column: SQL) => drizzleSql`${column}`,
        fromMillis: (millis: SQL) => drizzleSql`${millis}`,
        encodeInstant: (millis) => millis,
        decodeInstant: (value) => Number(value),
      },
      session: {
        table: explicitSessions,
        digest: "digest",
        expiresAt: "expiresAt",
      },
    });

    expect(yield* sessionCleanup.cleanup({ limit: 10 })).toEqual({ removed: 1, hasMore: false });
    expect(yield* sql`select digest from explicit_sessions`).toEqual([{ digest: "d-live" }]);
  }).pipe(
    Effect.provide(
      Layer.mergeAll(
        sqliteDatabaseLayer,
        Layer.effect(SqlClient.SqlClient, SqlClient.SqlClient),
        Hooks.LifecycleHooks.empty,
      ).pipe(Layer.provide(SqliteClient.layer({ filename: ":memory:" }))),
    ),
  ),
);
