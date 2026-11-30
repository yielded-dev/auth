import * as SimpleWebAuthnServer from "@yielded/auth-simplewebauthn/Server";
import * as Effect from "effect/Effect";
import { expect, it } from "vite-plus/test";

const profile = (origins: readonly [string, ...Array<string>]) => ({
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
});

// Android Credential Manager reports passkey ceremonies from a native app with the
// origin `android:apk-key-hash:<base64url SHA-256 of the signing certificate>`.
it("accepts an Android app origin", async () => {
  await Effect.runPromise(
    SimpleWebAuthnServer.make({
      profiles: [
        profile([
          "https://example.com",
          "android:apk-key-hash:Ab_c-0123456789abcdefghijklmnopqrstuvwxyzAB",
        ]),
      ],
    }),
  );
});

it("rejects a malformed Android app origin", async () => {
  const error = await Effect.runPromise(
    Effect.flip(
      SimpleWebAuthnServer.make({
        profiles: [profile(["android:apk-key-hash:not-a-hash"])],
      }),
    ),
  );

  expect(error._tag).toBe("PasskeyConfigurationError");
});
