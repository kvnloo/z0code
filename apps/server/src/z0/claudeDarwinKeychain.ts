// @effect-diagnostics nodeBuiltinImport:off - SHA-256 keychain suffix and security CLI fallback when ChildProcessSpawner is omitted.
import * as NodeChildProcess from "node:child_process";
import * as NodeCrypto from "node:crypto";

import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import { ChildProcess, ChildProcessSpawner } from "effect/process";

const Credentials = Schema.Struct({
  claudeAiOauth: Schema.optional(Schema.Struct({ accessToken: Schema.optional(Schema.String) })),
});
const decodeCredentials = Schema.decodeEffect(Schema.fromJsonString(Credentials));

/** Claude Code keys macOS Keychain items by the first 8 hex chars of SHA-256(realpath(configDir)). */
export function darwinKeychainServices(
  realConfigDir: string,
  defaultClaudeDir: string,
): ReadonlyArray<string> {
  const sha8 = NodeCrypto.createHash("sha256").update(realConfigDir).digest("hex").slice(0, 8);
  const hashed = `Claude Code-credentials-${sha8}`;
  return realConfigDir === defaultClaudeDir ? [hashed, "Claude Code-credentials"] : [hashed];
}

const readKeychainSecret = Effect.fn("claudeDarwinKeychain.readKeychainSecret")(function* (
  service: string,
) {
  const spawnerOpt = yield* Effect.serviceOption(ChildProcessSpawner.ChildProcessSpawner);
  if (Option.isSome(spawnerOpt)) {
    return yield* spawnerOpt.value
      .string(ChildProcess.make("security", ["find-generic-password", "-w", "-s", service]))
      .pipe(
        Effect.timeout("5 seconds"),
        Effect.orElseSucceed(() => undefined),
      );
  }
  return yield* Effect.callback<string | undefined>((resume) => {
    const child = NodeChildProcess.execFile(
      "security",
      ["find-generic-password", "-w", "-s", service],
      { timeout: 5000, encoding: "utf8" },
      (error, stdout) => {
        resume(Effect.succeed(error ? undefined : stdout));
      },
    );
    return Effect.sync(() => {
      child.kill();
    });
  });
});

export const readDarwinClaudeAccessToken = Effect.fn("claudeDarwinKeychain.readAccessToken")(
  function* (configDir: string) {
    const fs = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const homeDir = yield* HostProcess.HomeDirectory;
    const realConfigDir = yield* fs
      .realPath(configDir)
      .pipe(Effect.orElseSucceed(() => path.resolve(configDir)));
    const rawDefaultDir = path.join(homeDir, ".claude");
    const defaultClaudeDir = yield* fs
      .realPath(rawDefaultDir)
      .pipe(Effect.orElseSucceed(() => rawDefaultDir));

    for (const service of darwinKeychainServices(realConfigDir, defaultClaudeDir)) {
      const raw = yield* readKeychainSecret(service);
      if (!raw || !raw.trim()) continue;
      const decoded = yield* decodeCredentials(raw.trim()).pipe(
        Effect.orElseSucceed(() => undefined),
      );
      const token = decoded?.claudeAiOauth?.accessToken?.trim();
      if (token) return token;
    }
    return undefined;
  },
);
