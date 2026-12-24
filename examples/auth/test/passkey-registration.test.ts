import * as BunCrypto from "@effect/platform-bun/BunCrypto";
import { SqliteClient } from "@effect/sql-sqlite-node";
import { it } from "@effect/vitest";
import { Auth, Hooks, Passkey, Sessions } from "@yielded/auth";
import * as Native from "@yielded/auth-persistence-drizzle/SqliteNode";
import { Array, Effect, Layer, Redacted, Schema } from "effect";
import { SqlClient } from "effect/sql";
import { expect } from "vite-plus/test";

import * as Tables from "../src/passkey-sqlite-schema";

const claims = Schema.Struct({});
const sessions = Sessions.make(claims);

const module = Passkey.makeRegistration({
  policy: Tables.policy,
  registration: Tables.registrationSchema,
}).bind({
  namespace: Tables.base.moduleId,
  sessionNamespace: sessions.moduleId,
  sessions,
  claims,
});

const database = Layer.effectDiscard(Tables.migrate).pipe(
  Layer.provideMerge(SqliteClient.layer({ filename: ":memory:" })),
);

const storage = Layer.unwrap(
  Effect.gen(function* () {
    const services = yield* Native.makePasskeyRegistrationServices(Tables.registrationMapping);

    return Layer.mergeAll(
      Layer.succeed(Passkey.PasskeyPersistence, services.passkeyPersistence),
      Layer.succeed(module.RegistrationAuthority, services.passkeyRegistrationAuthority),
    );
  }),
).pipe(Layer.provide(Native.databaseLayer), Layer.provideMerge(database));

const protocol = Layer.succeed(Passkey.PasskeyProtocol, {
  prepareAuthentication: () => Effect.die("Not used by registration"),
  verifyAuthentication: () => Effect.die("Not used by registration"),
  prepareRegistration: ({ profile, challenge, timeoutMillis, userHandle, name, displayName }) =>
    Effect.succeed(
      Passkey.PasskeyRegistrationOptions.make({
        challenge,
        rp: { id: profile.rpId, name: profile.rpName },
        user: { id: userHandle, name, displayName },
        pubKeyCredParams: Array.map(profile.algorithms, (alg) => ({
          type: "public-key" as const,
          alg,
        })),
        timeout: timeoutMillis,
        attestation: "none",
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        excludeCredentials: [],
      }),
    ),
  verifyRegistration: () =>
    Effect.succeed(
      Passkey.PasskeyRegistrationVerified.make({
        protocolCredentialId: Passkey.PasskeyProtocolCredentialId.make("AQ"),
        publicKey: "AQ",
        algorithm: -7,
        userVerified: true,
        backupEligible: true,
        backupState: true,
        counter: 0,
      }),
    ),
});

const keyring = {
  activeKeyId: "test",
  keys: [{ id: "test", material: Redacted.make("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") }],
};

const live = module.layer.pipe(
  Layer.provide(module.binding.layer),
  Layer.provide([
    protocol,
    Auth.RequestBindingConfig.layer({ generation: 1, lifetimeMillis: 300000, keyring }),
    Passkey.PasskeyConfig.layer({ profiles: [Tables.profile] }),
  ]),
  Layer.provideMerge(storage),
  Layer.provide([BunCrypto.layer, Hooks.LifecycleHooks.empty]),
);

// Regression: https://github.com/yielded-dev/auth/commit/5259166
it.live("registers a new subject with its first passkey", () =>
  Effect.gen(function* () {
    const service = yield* module.Registrations;
    const sql = yield* SqlClient.SqlClient;
    const guest = { _tag: "Guest" as const };

    const started = yield* service.begin(guest, {
      flowId: Passkey.PasskeyBegin.fields.flowId.make("registration"),
      commandId: Passkey.PasskeyBegin.fields.commandId.make("registration"),
      profileId: Tables.profile.profileId,
      registration: { accountId: "account", name: "Example" },
    });

    const binding = started.credentialCommands.find((command) => command._tag === "Issue");

    if (binding?._tag !== "Issue") return yield* Effect.die("Missing request binding");

    const completed = yield* service.complete(guest, {
      flowId: started.value.flowId,
      bindingCredential: binding.credential,
      response: Redacted.make("registration-response"),
    });

    expect(completed.value._tag).toBe("RegistrationAccepted");
    expect(yield* sql`SELECT id, status FROM passkey_subject`).toEqual([
      { id: "account", status: "active" },
    ]);
    expect(yield* sql`SELECT subjectId, status FROM passkey_credential`).toEqual([
      { subjectId: "account", status: "active" },
    ]);
    expect(yield* sql`SELECT flowId FROM passkey_flow`).toEqual([]);
  }).pipe(Effect.provide(live)),
);
