import type { ProviderInstanceConfig } from "@t3tools/contracts";

import { usePrimarySettings } from "./hooks/useSettings";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * The Hermes Meetings page T3 may open, or `null` when the configured value is not a trusted
 * entry point. Only plain https (or http on loopback) page URLs pass: anything that could carry a
 * credential (userinfo, a query, or a fragment such as Meetings' `#token=`) is refused, so a bearer
 * link is never stored, shown or opened from T3.
 */
export function resolveHermesMeetingsUrl(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed === "") return null;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  const secure = url.protocol === "https:";
  const loopback = url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname);
  if (!secure && !loopback) return null;
  if (url.username !== "" || url.password !== "") return null;
  if (url.search !== "" || url.hash !== "" || trimmed.includes("#") || trimmed.includes("?")) {
    return null;
  }
  return url.toString();
}

function readMeetingsUrl(config: unknown): unknown {
  if (typeof config !== "object" || config === null) return undefined;
  return (config as { readonly meetingsUrl?: unknown }).meetingsUrl;
}

/**
 * The launcher target: the first enabled `hermes` provider instance whose `meetingsUrl` passes
 * {@link resolveHermesMeetingsUrl}. `null` (launcher hidden) when Hermes is off or no URL is set.
 */
export function selectHermesMeetingsUrl(
  providerInstances: Readonly<Record<string, ProviderInstanceConfig>> | undefined,
): string | null {
  if (providerInstances === undefined) return null;
  for (const instance of Object.values(providerInstances)) {
    if (instance.driver !== "hermes" || instance.enabled !== true) continue;
    const url = resolveHermesMeetingsUrl(readMeetingsUrl(instance.config));
    if (url !== null) return url;
  }
  return null;
}

/** The Meetings launcher URL from the primary server's settings; `null` hides the launcher. */
export function useHermesMeetingsUrl(): string | null {
  return usePrimarySettings((settings) => selectHermesMeetingsUrl(settings.providerInstances));
}
