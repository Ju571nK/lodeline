import { Link } from '@tanstack/react-router';
import type { Scope, ToolAiGuard } from '@/api/fleet';
import type { ProxySummary } from '@/api/proxies';
import { Card } from '@/components/Host/HostMetaCard';
import { useHostsConfiguredFor, useProxyDirectory } from '@/hooks/useProxyLinks';
import { humanTool, scopeLabel } from '@/lib/labels';
import {
  type ConfiguredClient,
  type HostClient,
  type HostProxyLink,
  hostClients,
  hostProxyLinks,
} from '@/lib/proxyLink';

const NOTE =
  'This is configuration, not proof of calls: a client config names the proxy’s origin. The client may not have run, and which token it holds is unknown. A URL with no scheme never matches.';

function clientLabel(tool: string, scope: Scope | null, serverName: string) {
  return [humanTool(tool), scope ? scopeLabel(scope) : null, serverName || null]
    .filter(Boolean)
    .join(' · ');
}

/**
 * On a host page: MCP clients configured to use a registered proxy. It renders nothing when the
 * host has no remote MCP client, the proxy list cannot be read, or no proxy has a matching
 * `client_origin` (an older server sends none).
 */
export function HostProxyLinks({ byTool }: { byTool: Record<string, ToolAiGuard> }) {
  const clients = hostClients(byTool);
  const { proxies } = useProxyDirectory(clients.length > 0);
  if (clients.length === 0) return null;
  const links = hostProxyLinks(clients, proxies);
  return links.length > 0 ? <HostProxyLinksView links={links} /> : null;
}

export function HostProxyLinksView({ links }: { links: HostProxyLink[] }) {
  return (
    <section aria-label="MCP clients pointing at a registered proxy" className="mb-4">
      <Card title="MCP clients pointing at a registered proxy">
        <ul className="space-y-2 text-xs">
          {links.map(({ proxy, clients }) => (
            <li key={proxy.proxy_id}>
              <Link
                to="/proxies/$proxyId"
                params={{ proxyId: proxy.proxy_id }}
                className="font-medium text-accent hover:underline"
              >
                {proxy.display_name}
              </Link>{' '}
              <span className="font-mono text-text-subtle">{proxy.proxy_id}</span>
              <ul className="mt-1 space-y-0.5 pl-3 text-text-muted">
                {clients.map((c: ConfiguredClient) => (
                  <li key={`${c.tool}:${JSON.stringify(c.scope)}:${c.serverName}:${c.url}`}>
                    {clientLabel(c.tool, c.scope, c.serverName)}
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
        <p className="mt-2 text-xs text-text-subtle">{NOTE}</p>
      </Card>
    </section>
  );
}

/**
 * On a proxy page: hosts with a client configured for this proxy. It renders nothing when the
 * proxy has no `client_origin` or the assessments cannot be read.
 */
export function ProxyConfiguredHosts({ proxy }: { proxy: ProxySummary }) {
  const { hosts, error, loading, partial, scanned } = useHostsConfiguredFor(proxy.client_origin);
  if (!proxy.client_origin || error) return null;
  return (
    <ProxyConfiguredHostsView hosts={hosts} loading={loading} partial={partial} scanned={scanned} />
  );
}

export function ProxyConfiguredHostsView({
  hosts,
  loading,
  partial,
  scanned,
}: {
  hosts: HostClient[];
  loading: boolean;
  partial: boolean;
  scanned: number;
}) {
  return (
    <section aria-label="Hosts with a client configured for this proxy">
      <Card title="Hosts with a client configured for this proxy">
        {loading ? (
          <p className="text-xs text-text-muted">Looking at recent assessments…</p>
        ) : hosts.length === 0 ? (
          <p className="text-xs text-text-muted">
            No host in the {scanned} most recent assessments has a client config for this proxy’s
            origin.
          </p>
        ) : (
          <ul className="space-y-1 text-xs">
            {hosts.map((h) => (
              <li
                key={`${h.hostId}:${h.client.tool}:${JSON.stringify(h.client.scope)}:${h.client.url}`}
              >
                <Link
                  to="/hosts/$hostId"
                  params={{ hostId: h.hostId }}
                  className="font-mono text-accent hover:underline"
                >
                  {h.hostId}
                </Link>{' '}
                <span className="text-text-muted">
                  {clientLabel(h.client.tool, h.client.scope, h.client.serverName)}
                </span>
              </li>
            ))}
          </ul>
        )}
        <p className="mt-2 text-xs text-text-subtle">
          From each host’s latest assessment among the {scanned} most recent
          {partial ? ' (older assessments were not read, so this list can be incomplete)' : ''}.{' '}
          {NOTE}
        </p>
      </Card>
    </section>
  );
}
