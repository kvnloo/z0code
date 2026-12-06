import type { ProviderInstanceConfig } from "@t3tools/contracts";
import { ProviderDriverKind } from "@t3tools/contracts";
import { describe, expect, it } from "vite-plus/test";

import { resolveHermesMeetingsUrl, selectHermesMeetingsUrl } from "./hermesMeetings";

const MEETINGS = "https://studio.example.ts.net:9443/";

const hermes = (enabled: boolean, config: unknown): ProviderInstanceConfig => ({
  driver: ProviderDriverKind.make("hermes"),
  enabled,
  config,
});

describe("resolveHermesMeetingsUrl", () => {
  it("is off for a missing, blank or non-string value", () => {
    expect(resolveHermesMeetingsUrl(undefined)).toBeNull();
    expect(resolveHermesMeetingsUrl(null)).toBeNull();
    expect(resolveHermesMeetingsUrl("")).toBeNull();
    expect(resolveHermesMeetingsUrl("   ")).toBeNull();
    expect(resolveHermesMeetingsUrl(42)).toBeNull();
  });

  it("accepts an https page and loopback http", () => {
    expect(resolveHermesMeetingsUrl(` ${MEETINGS} `)).toBe(MEETINGS);
    expect(resolveHermesMeetingsUrl("http://127.0.0.1:9443/")).toBe("http://127.0.0.1:9443/");
    expect(resolveHermesMeetingsUrl("http://localhost:9443")).toBe("http://localhost:9443/");
  });

  it("refuses plain http off loopback and non-web schemes", () => {
    expect(resolveHermesMeetingsUrl("http://studio.example.ts.net:9443/")).toBeNull();
    expect(resolveHermesMeetingsUrl("javascript:alert(1)")).toBeNull();
    expect(resolveHermesMeetingsUrl("file:///etc/passwd")).toBeNull();
    expect(resolveHermesMeetingsUrl("not a url")).toBeNull();
  });

  it("refuses anything that could carry a credential", () => {
    expect(resolveHermesMeetingsUrl(`${MEETINGS}#token=abc`)).toBeNull();
    expect(resolveHermesMeetingsUrl(`${MEETINGS}#`)).toBeNull();
    expect(resolveHermesMeetingsUrl(`${MEETINGS}?token=abc`)).toBeNull();
    expect(resolveHermesMeetingsUrl("https://kevin:secret@studio.example.ts.net:9443/")).toBeNull();
  });
});

describe("selectHermesMeetingsUrl", () => {
  it("is off with no Hermes instance", () => {
    expect(selectHermesMeetingsUrl(undefined)).toBeNull();
    expect(selectHermesMeetingsUrl({})).toBeNull();
    expect(
      selectHermesMeetingsUrl({
        codex: {
          driver: ProviderDriverKind.make("codex"),
          enabled: true,
          config: { meetingsUrl: MEETINGS },
        },
      }),
    ).toBeNull();
  });

  it("is off when Hermes is disabled or has no URL", () => {
    expect(
      selectHermesMeetingsUrl({ hermes: hermes(false, { meetingsUrl: MEETINGS }) }),
    ).toBeNull();
    expect(selectHermesMeetingsUrl({ hermes: hermes(true, {}) })).toBeNull();
    expect(selectHermesMeetingsUrl({ hermes: hermes(true, undefined) })).toBeNull();
    expect(selectHermesMeetingsUrl({ hermes: hermes(true, { meetingsUrl: "" }) })).toBeNull();
  });

  it("opens the configured page of an enabled Hermes instance", () => {
    expect(selectHermesMeetingsUrl({ hermes: hermes(true, { meetingsUrl: MEETINGS }) })).toBe(
      MEETINGS,
    );
    expect(
      selectHermesMeetingsUrl({
        hermes: hermes(true, { meetingsUrl: "" }),
        hermes_studio: hermes(true, { meetingsUrl: MEETINGS }),
      }),
    ).toBe(MEETINGS);
  });
});
