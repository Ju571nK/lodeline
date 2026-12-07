import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  createMemoryHistory,
  createRootRoute,
  createRouter,
  RouterProvider,
} from '@tanstack/react-router';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/client';
import type { ToolAiGuard } from '@/api/fleet';
import { HostProxyLinks, ProxyConfiguredHosts } from './ProxyLinks';
import { proxyDetail } from './proxy.fixture';

const { fleetProxies, fleetEvents } = vi.hoisted(() => ({
  fleetProxies: vi.fn(),
  fleetEvents: vi.fn(),
}));
vi.mock('@/api/proxies', async (orig) => ({ ...(await orig<object>()), fleetProxies }));
vi.mock('@/api/fleet', async (orig) => ({ ...(await orig<object>()), fleetEvents }));

afterEach(cleanup);
beforeEach(() => {
  fleetProxies.mockReset();
  fleetEvents.mockReset();
});

async function renderIn(node: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const root = createRootRoute({
    component: () => (
      <QueryClientProvider client={client}>
        <div data-testid="page">{node}</div>
      </QueryClientProvider>
    ),
  });
  render(
    <RouterProvider router={createRouter({ routeTree: root, history: createMemoryHistory() })} />,
  );
  return screen.findByTestId('page');
}

const byTool = (url: string): Record<string, ToolAiGuard> => ({
  claude_code: {
    score: 3,
    bucket: 'medium',
    assessed_ts: '2026-12-01T00:00:00Z',
    is_reattestation: false,
    scope: { kind: 'user_global' },
    reasons: [{ kind: 'mcp_server_remote', server_name: 'docs', url }],
  },
});
const page = (items: unknown[]) => ({ items, next_cursor: null });
const px = (client_origin?: string) =>
  proxyDetail({
    proxy_id: 'px-a',
    display_name: 'Proxy A',
    ...(client_origin ? { client_origin } : {}),
  });

describe('host panel containers', () => {
  it('shows the link when a registered proxy has the client origin', async () => {
    fleetProxies.mockResolvedValue(page([px('https://proxy.example.com')]));
    const el = await renderIn(<HostProxyLinks byTool={byTool('https://Proxy.Example.com:443')} />);
    await waitFor(() => expect(el).toHaveTextContent('Proxy A'));
  });

  it('renders nothing for an older server (no client_origin anywhere), and for a host with no remote client', async () => {
    fleetProxies.mockResolvedValue(page([px()]));
    const el = await renderIn(<HostProxyLinks byTool={byTool('https://proxy.example.com')} />);
    await waitFor(() => expect(fleetProxies).toHaveBeenCalled());
    expect(el).toBeEmptyDOMElement();
    cleanup();
    fleetProxies.mockClear();
    const none = await renderIn(<HostProxyLinks byTool={{}} />);
    expect(none).toBeEmptyDOMElement();
    expect(fleetProxies).not.toHaveBeenCalled();
  });

  it('renders nothing when the proxy list cannot be read', async () => {
    fleetProxies.mockRejectedValue(new ApiError(503, 'proxy_reads_unavailable', 'no'));
    const el = await renderIn(<HostProxyLinks byTool={byTool('https://proxy.example.com')} />);
    await waitFor(() => expect(fleetProxies).toHaveBeenCalled());
    expect(el).toBeEmptyDOMElement();
  });
});

describe('proxy panel containers', () => {
  it('renders nothing and reads nothing for a proxy without a client origin', async () => {
    const el = await renderIn(<ProxyConfiguredHosts proxy={px()} />);
    expect(el).toBeEmptyDOMElement();
    expect(fleetEvents).not.toHaveBeenCalled();
  });

  it('renders nothing when the assessments cannot be read', async () => {
    fleetEvents.mockRejectedValue(new ApiError(500, 'internal', 'no'));
    const el = await renderIn(<ProxyConfiguredHosts proxy={px('https://proxy.example.com')} />);
    await waitFor(() => expect(fleetEvents).toHaveBeenCalled());
    await waitFor(() => expect(el).toBeEmptyDOMElement());
  });

  it('lists a host whose latest assessment names the origin', async () => {
    fleetEvents.mockResolvedValue({
      events: [
        {
          event_id: 'e1',
          ts: '2026-12-01T00:00:00Z',
          host_id: 'h-1',
          evidence: {
            kind: 'ai_guard_risk_assessed',
            tool: 'codex',
            scope: { kind: 'user_global' },
            reasons: [
              { kind: 'mcp_server_remote', server_name: 'm', url: 'https://proxy.example.com' },
            ],
          },
        },
      ],
      next_cursor: null,
    });
    const el = await renderIn(<ProxyConfiguredHosts proxy={px('https://proxy.example.com')} />);
    await waitFor(() => expect(el).toHaveTextContent('h-1'));
  });
});
