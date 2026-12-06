// @effect-diagnostics nodeBuiltinImport:off - test verifies deterministic SHA-256 keychain service naming.
import * as NodeCrypto from "node:crypto";

import * as NodeServices from "@effect/platform-node/NodeServices";
import { it as effectIt } from "@effect/vitest";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as Sink from "effect/Sink";
import * as Stream from "effect/Stream";
import { HttpClient, HttpClientResponse } from "effect/http";
import { ChildProcessSpawner } from "effect/process";
import { describe, expect, it } from "vite-plus/test";

import * as ClaudeResetCredits from "../provider/claudeResetCredits.ts";
import { darwinKeychainServices, readDarwinClaudeAccessToken } from "./claudeDarwinKeychain.ts";

const encoder = new TextEncoder();

function mockKeychainSpawner(lookup: Record<string, string>) {
  const seenServices: Array<string> = [];
  const layer = Layer.succeed(
    ChildProcessSpawner.ChildProcessSpawner,
    ChildProcessSpawner.make((command) => {
      const cmd = command as unknown as { args: ReadonlyArray<string> };
      const service = cmd.args[cmd.args.length - 1] ?? "";
      seenServices.push(service);
      const stdout = lookup[service] ?? "";
      const code = service in lookup ? 0 : 44;
      return Effect.succeed(
        ChildProcessSpawner.makeHandle({
          pid: ChildProcessSpawner.ProcessId(1),
          exitCode: Effect.succeed(ChildProcessSpawner.ExitCode(code)),
          isRunning: Effect.succeed(false),
          kill: () => Effect.void,
          unref: Effect.succeed(Effect.void),
          stdin: Sink.drain,
          stdout: Stream.make(encoder.encode(stdout)),
          stderr: Stream.empty,
          all: Stream.empty,
          getInputFd: () => Sink.drain,
          getOutputFd: () => Stream.empty,
        }),
      );
    }),
  );
  return { layer, seenServices };
}

describe("darwinKeychainServices", () => {
  it("computes the SHA-256 suffix and appends the legacy name only for ~/.claude", () => {
    const customDir = "/Users/kvn/.claude-ultra";
    const defaultDir = "/Users/kvn/.claude";
    const expectedCustom = `Claude Code-credentials-${NodeCrypto.createHash("sha256").update(customDir).digest("hex").slice(0, 8)}`;
    const expectedDefault = `Claude Code-credentials-${NodeCrypto.createHash("sha256").update(defaultDir).digest("hex").slice(0, 8)}`;

    expect(darwinKeychainServices(customDir, defaultDir)).toEqual([expectedCustom]);
    expect(darwinKeychainServices(defaultDir, defaultDir)).toEqual([
      expectedDefault,
      "Claude Code-credentials",
    ]);
  });
});

effectIt.layer(NodeServices.layer)("claudeDarwinKeychain", (it) => {
  it.effect("reads keychain OAuth tokens on darwin and passes them to readClaudeResetCredits", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const configDir = yield* fs.realPath(yield* fs.makeTempDirectoryScoped());
      const defaultDir = path.join(
        yield* fs.realPath(yield* fs.makeTempDirectoryScoped()),
        ".claude",
      );
      const svc = darwinKeychainServices(configDir, defaultDir)[0]!;
      const { layer: spawnerLayer, seenServices } = mockKeychainSpawner({
        [svc]: JSON.stringify({ claudeAiOauth: { accessToken: "oauth-darwin-secret" } }),
      });
      const client = HttpClient.make((request) => {
        expect(request.headers.authorization).toBe("Bearer oauth-darwin-secret");
        return Effect.succeed(
          HttpClientResponse.fromWeb(
            request,
            Response.json({
              cedar_ember: {
                eligible: true,
                next_grant_id: "full-reset-2611",
                grants: [
                  {
                    id: "full-reset-2611",
                    resets_left: 1,
                    usable_now: true,
                    type: "weekly",
                    gives_back_weekly: false,
                    ends_at: "2026-12-10T22:00:00Z",
                  },
                ],
              },
            }),
          ),
        );
      });
      const credits = yield* ClaudeResetCredits.readClaudeResetCredits(configDir, "2.1.332").pipe(
        Effect.provideService(HostProcess.Platform, "darwin"),
        Effect.provideService(HttpClient.HttpClient, client),
        Effect.provide(spawnerLayer),
      );
      expect(seenServices).toEqual([svc]);
      expect(credits).toMatchObject({ availableCount: 1, nextCreditId: "full-reset-2611" });
    }),
  );

  it.effect("falls back to legacy Claude Code-credentials for default ~/.claude", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const homeDir = yield* fs.realPath(yield* fs.makeTempDirectoryScoped());
      const configDir = path.join(homeDir, ".claude");
      yield* fs.makeDirectory(configDir);
      const services = darwinKeychainServices(configDir, configDir);
      const { layer: spawnerLayer, seenServices } = mockKeychainSpawner({
        "Claude Code-credentials": JSON.stringify({
          claudeAiOauth: { accessToken: "legacy-token" },
        }),
      });
      const token = yield* readDarwinClaudeAccessToken(configDir).pipe(
        Effect.provideService(HostProcess.HomeDirectory, homeDir),
        Effect.provide(spawnerLayer),
      );
      expect(seenServices).toEqual(services);
      expect(token).toBe("legacy-token");
    }),
  );

  it.effect("returns undefined cleanly on missing or malformed keychain entries", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const configDir = yield* fs.realPath(yield* fs.makeTempDirectoryScoped());
      const svc = darwinKeychainServices(configDir, `${configDir}-other/.claude`)[0]!;
      const { layer: spawnerLayer } = mockKeychainSpawner({ [svc]: "not-json" });
      const client = HttpClient.make(() => Effect.die("must not send a request"));
      const credits = yield* ClaudeResetCredits.readClaudeResetCredits(configDir, "2.1.332").pipe(
        Effect.provideService(HostProcess.Platform, "darwin"),
        Effect.provideService(HttpClient.HttpClient, client),
        Effect.provide(spawnerLayer),
      );
      expect(credits).toBeUndefined();
    }),
  );
});
