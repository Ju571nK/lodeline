import type { AiGuardEvidence, Event, ReasonLike, Scope, ToolAiGuard } from '@/api/fleet';
import type { ProxySummary } from '@/api/proxies';

/**
 * Links a host's MCP client configs to registered proxies by origin. A link is configuration
 * only: a client config on the host names the proxy's origin. It does not show that the client
 * ran, which token it holds or that a call reached the proxy.
 */

/** A client config that points at a remote MCP server. */
export interface ConfiguredClient {
  tool: string;
  scope: Scope | null;
  serverName: string;
  url: string;
}

/**
 * The canonical origin of `raw`: lowercase scheme and host, the default port dropped, an IPv6
 * literal by its parsed address. `null` for anything that is not an `http(s)://` URL, which
 * includes the agent's scheme-less `host[:port]` form. That form never matches.
 */
export function canonicalOrigin(raw: string): string | null {
  if (!/^https?:\/\//i.test(raw)) return null;
  try {
    return new URL(raw).origin;
  } catch {
    return null;
  }
}

function remoteReasons(reasons: ReasonLike[] | null | undefined) {
  return (reasons ?? []).filter(
    (r): r is ReasonLike & { url: string } =>
      r.kind === 'mcp_server_remote' && typeof r.url === 'string',
  );
}

function clientsOf(
  tool: string,
  scope: Scope | null,
  reasons: ReasonLike[] | null | undefined,
): ConfiguredClient[] {
  return remoteReasons(reasons).map((r) => ({
    tool,
    scope,
    serverName: typeof r.server_name === 'string' ? r.server_name : '',
    url: r.url,
  }));
}

/** Every remote MCP client config in a host's current per-tool AI Guard rollup. */
export function hostClients(byTool: Record<string, ToolAiGuard>): ConfiguredClient[] {
  return Object.entries(byTool).flatMap(([tool, t]) => clientsOf(tool, t.scope ?? null, t.reasons));
}

export interface HostProxyLink {
  proxy: ProxySummary;
  clients: ConfiguredClient[];
}

/** The proxies whose `client_origin` a client config of the host names, in the proxies' order. */
export function hostProxyLinks(
  clients: ConfiguredClient[],
  proxies: ProxySummary[],
): HostProxyLink[] {
  const byOrigin = new Map<string, ConfiguredClient[]>();
  for (const c of clients) {
    const origin = canonicalOrigin(c.url);
    if (origin) byOrigin.set(origin, [...(byOrigin.get(origin) ?? []), c]);
  }
  const links: HostProxyLink[] = [];
  for (const proxy of proxies) {
    const origin = proxy.client_origin ? canonicalOrigin(proxy.client_origin) : null;
    const matched = origin ? byOrigin.get(origin) : undefined;
    if (matched) links.push({ proxy, clients: matched });
  }
  return links;
}

export interface HostClient {
  hostId: string;
  assessedTs: string;
  client: ConfiguredClient;
}

/**
 * The hosts whose latest assessment of a config source names `clientOrigin`. Events are folded
 * to the newest per host, tool, scope, user and rule pack, so an older assessment does not
 * outvote a newer one that no longer lists the server.
 */
export function hostsConfiguredFor(clientOrigin: string, events: Event[]): HostClient[] {
  const target = canonicalOrigin(clientOrigin);
  if (!target) return [];
  const newest = new Map<string, { ev: Event; ai: AiGuardEvidence }>();
  for (const ev of events) {
    if (ev.evidence?.kind !== 'ai_guard_risk_assessed') continue;
    const ai = ev.evidence as AiGuardEvidence;
    const key = JSON.stringify([
      ev.host_id,
      ai.tool,
      ai.scope,
      ai.user ?? null,
      ai.rule_pack_id ?? null,
    ]);
    const prev = newest.get(key);
    if (!prev || Date.parse(ev.ts) > Date.parse(prev.ev.ts)) newest.set(key, { ev, ai });
  }
  return [...newest.values()]
    .flatMap(({ ev, ai }) =>
      clientsOf(ai.tool, ai.scope ?? null, ai.reasons)
        .filter((c) => canonicalOrigin(c.url) === target)
        .map((client) => ({ hostId: ev.host_id, assessedTs: ev.ts, client })),
    )
    .sort((a, b) => a.hostId.localeCompare(b.hostId) || a.client.tool.localeCompare(b.client.tool));
}
