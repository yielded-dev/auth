import { it } from "@effect/vitest";
import * as Passkey from "@yielded/auth/Passkey";
import * as Effect from "effect/Effect";
import { expect } from "vite-plus/test";

const budget = { limit: 10, windowMillis: 60000 };

const policy = (origins: readonly [string, ...Array<string>]) => ({
  profiles: [
    {
      profileId: "default",
      rpId: "example.com",
      rpName: "Example",
      origins,
      developmentLocalhost: false,
      residentKey: "required" as const,
      userVerification: "required" as const,
      primarySignIn: true,
      attestation: "none" as const,
      algorithms: [-7, -257] as const,
    },
  ] as const,
  lifetimeMillis: 60000,
  admission: { global: budget, subject: budget, target: budget },
});

// Android Credential Manager reports passkey ceremonies from a native app with the
// origin `android:apk-key-hash:<base64url SHA-256 of the signing certificate>`.
it.effect("accepts an Android app origin", () =>
  Passkey.validatePasskeyPolicy(
    policy([
      "https://example.com",
      "android:apk-key-hash:Ab_c-0123456789abcdefghijklmnopqrstuvwxyzAB",
    ]),
  ),
);

it.effect("rejects a malformed Android app origin", () =>
  Effect.gen(function* () {
    const error = yield* Effect.flip(
      Passkey.validatePasskeyPolicy(policy(["android:apk-key-hash:not-a-hash"])),
    );

    expect(error._tag).toBe("PasskeyConfigurationError");
  }),
);
