import { describe, expect, it } from 'vitest';
import type { Event, ToolAiGuard } from '@/api/fleet';
import type { ProxySummary } from '@/api/proxies';
import { proxyDetail } from '@/components/Proxy/proxy.fixture';
import { canonicalOrigin, hostClients, hostProxyLinks, hostsConfiguredFor } from './proxyLink';

const proxy = (id: string, client_origin?: string): ProxySummary => ({
  ...proxyDetail({ proxy_id: id, display_name: `Proxy ${id}` }),
  client_origin,
});

const tool = (
  urls: string[],
  scope: ToolAiGuard['scope'] = { kind: 'user_global' },
): ToolAiGuard => ({
  score: 3,
  bucket: 'medium',
  assessed_ts: '2026-12-01T00:00:00Z',
  is_reattestation: false,
  scope,
  reasons: urls.map((url, i) => ({ kind: 'mcp_server_remote', server_name: `s${i}`, url })),
});

describe('canonicalOrigin', () => {
  it.each([
    ['HTTPS://Proxy.Example.COM:443', 'https://proxy.example.com'],
    ['https://proxy.example.com', 'https://proxy.example.com'],
    ['http://proxy.internal:80', 'http://proxy.internal'],
    ['http://proxy.internal:8480', 'http://proxy.internal:8480'],
    ['https://proxy.example.com:8443', 'https://proxy.example.com:8443'],
    ['https://[2001:DB8:0:0:0:0:0:1]:8443', 'https://[2001:db8::1]:8443'],
    ['https://[2001:db8::1]:443', 'https://[2001:db8::1]'],
  ])('%s is %s', (raw, want) => {
    expect(canonicalOrigin(raw)).toBe(want);
  });

  it.each([
    'proxy.example.com',
    'proxy.example.com:8443',
    'localhost:8480',
    '',
    'ftp://a.example',
    'https://',
  ])('a URL with no http(s) scheme or no host (%j) has no origin', (raw) => {
    expect(canonicalOrigin(raw)).toBeNull();
  });
});

describe('hostProxyLinks', () => {
  it('matches a client config to a proxy by canonical origin', () => {
    const clients = hostClients({ claude_code: tool(['HTTPS://Proxy.Example.COM:443']) });
    const links = hostProxyLinks(clients, [
      proxy('a', 'https://proxy.example.com'),
      proxy('b', 'https://other.example.com'),
    ]);
    expect(links.map((l) => l.proxy.proxy_id)).toEqual(['a']);
    expect(links[0].clients).toMatchObject([{ tool: 'claude_code', serverName: 's0' }]);
  });

  it('matches an IPv6 literal by its parsed address and drops the default port', () => {
    const clients = hostClients({ codex: tool(['https://[2001:DB8:0:0:0:0:0:1]:443']) });
    expect(hostProxyLinks(clients, [proxy('a', 'https://[2001:db8::1]')])).toHaveLength(1);
  });

  it('does not match a different port, scheme or host', () => {
    const clients = hostClients({ codex: tool(['https://proxy.example.com:8443']) });
    for (const o of [
      'https://proxy.example.com',
      'http://proxy.example.com:8443',
      'https://proxy2.example.com:8443',
    ]) {
      expect(hostProxyLinks(clients, [proxy('a', o)])).toEqual([]);
    }
  });

  it('never matches a scheme-less URL, even when host and port agree', () => {
    const clients = hostClients({ codex: tool(['proxy.example.com:8443']) });
    expect(hostProxyLinks(clients, [proxy('a', 'https://proxy.example.com:8443')])).toEqual([]);
  });

  it('lists nothing when no proxy has a client origin (an older server) or the host has no remote client', () => {
    const clients = hostClients({ codex: tool(['https://proxy.example.com']) });
    expect(hostProxyLinks(clients, [proxy('a'), proxy('b')])).toEqual([]);
    expect(hostProxyLinks([], [proxy('a', 'https://proxy.example.com')])).toEqual([]);
    expect(hostClients({ codex: { ...tool([]), reasons: null } })).toEqual([]);
  });

  it('keeps one entry per proxy with every client that names it, across tools and scopes', () => {
    const clients = hostClients({
      claude_code: tool(['https://proxy.example.com']),
      cursor: tool(['https://proxy.example.com:443'], { kind: 'project', path: '/w/app' }),
    });
    const [link] = hostProxyLinks(clients, [proxy('a', 'https://proxy.example.com')]);
    expect(link.clients.map((c) => c.tool)).toEqual(['claude_code', 'cursor']);
  });
});

function assessed(
  host: string,
  ts: string,
  urls: string[],
  extra: Record<string, unknown> = {},
): Event {
  return {
    schema_version: 1,
    event_id: `${host}-${ts}`,
    ts,
    host_id: host,
    agent_version: '1',
    severity: 'info',
    source: {},
    subject: {},
    target_id: null,
    evidence: {
      kind: 'ai_guard_risk_assessed',
      tool: 'claude_code',
      scope: { kind: 'user_global' },
      score: 1,
      bucket: 'low',
      is_reattestation: false,
      reasons: urls.map((url) => ({ kind: 'mcp_server_remote', server_name: 'm', url })),
      ...extra,
    },
  };
}

describe('hostsConfiguredFor', () => {
  const origin = 'https://proxy.example.com';

  it('lists the hosts whose client config names the origin', () => {
    const hosts = hostsConfiguredFor(origin, [
      assessed('h2', '2026-12-02T00:00:00Z', ['HTTPS://PROXY.example.com:443']),
      assessed('h1', '2026-12-01T00:00:00Z', [origin]),
      assessed('h3', '2026-12-01T00:00:00Z', ['https://other.example.com']),
    ]);
    expect(hosts.map((h) => h.hostId)).toEqual(['h1', 'h2']);
  });

  it('uses only the newest assessment of a config source, so a removed server drops out', () => {
    const hosts = hostsConfiguredFor(origin, [
      assessed('h1', '2026-12-03T00:00:00Z', []),
      assessed('h1', '2026-12-01T00:00:00Z', [origin]),
    ]);
    expect(hosts).toEqual([]);
  });

  it('keeps separate config sources of one host apart', () => {
    const hosts = hostsConfiguredFor(origin, [
      assessed('h1', '2026-12-03T00:00:00Z', [], { scope: { kind: 'project', path: '/w' } }),
      assessed('h1', '2026-12-01T00:00:00Z', [origin]),
    ]);
    expect(hosts.map((h) => h.hostId)).toEqual(['h1']);
  });

  it('finds nothing for a scheme-less config, an invalid origin or other evidence kinds', () => {
    expect(
      hostsConfiguredFor(origin, [assessed('h1', '2026-12-01T00:00:00Z', ['proxy.example.com'])]),
    ).toEqual([]);
    expect(
      hostsConfiguredFor('proxy.example.com', [assessed('h1', '2026-12-01T00:00:00Z', [origin])]),
    ).toEqual([]);
    const other = assessed('h1', '2026-12-01T00:00:00Z', [origin]);
    other.evidence.kind = 'hook_invocation';
    expect(hostsConfiguredFor(origin, [other])).toEqual([]);
  });
});
