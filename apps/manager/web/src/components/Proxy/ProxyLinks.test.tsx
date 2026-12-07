import {
  createMemoryHistory,
  createRootRoute,
  createRouter,
  RouterProvider,
} from '@tanstack/react-router';
import { cleanup, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, describe, expect, it } from 'vitest';
import { HostProxyLinksView, ProxyConfiguredHostsView } from './ProxyLinks';
import { proxyDetail } from './proxy.fixture';

afterEach(cleanup);

async function renderIn(node: ReactNode) {
  const root = createRootRoute({ component: () => <div data-testid="page">{node}</div> });
  render(
    <RouterProvider router={createRouter({ routeTree: root, history: createMemoryHistory() })} />,
  );
  return screen.findByTestId('page');
}

describe('host panel', () => {
  it('names the proxy and the config source, and says it is configuration, not proof of calls', async () => {
    const page = await renderIn(
      <HostProxyLinksView
        links={[
          {
            proxy: proxyDetail({ proxy_id: 'px-a', display_name: 'Proxy A' }),
            clients: [
              {
                tool: 'claude_code',
                scope: { kind: 'user_global' },
                serverName: 'docs',
                url: 'https://proxy.example.com',
              },
            ],
          },
        ]}
      />,
    );
    expect(page).toHaveTextContent('MCP clients pointing at a registered proxy');
    expect(screen.getByRole('link', { name: 'Proxy A' })).toHaveAttribute('href', '/proxies/px-a');
    expect(page).toHaveTextContent('Claude Code · user global · docs');
    expect(page).toHaveTextContent('configuration, not proof of calls');
    expect(page).toHaveTextContent('A URL with no scheme never matches');
  });
});

describe('proxy panel', () => {
  const client = {
    tool: 'codex',
    scope: { kind: 'user_global' as const },
    serverName: 'm',
    url: 'https://p.example.com',
  };

  it('lists hosts and links to them', async () => {
    const page = await renderIn(
      <ProxyConfiguredHostsView
        hosts={[{ hostId: 'h-1', assessedTs: '2026-12-01T00:00:00Z', client }]}
        loading={false}
        partial={false}
        scanned={40}
      />,
    );
    expect(screen.getByRole('link', { name: 'h-1' })).toHaveAttribute('href', '/hosts/h-1');
    expect(page).toHaveTextContent('Hosts with a client configured for this proxy');
    expect(page).toHaveTextContent('configuration, not proof of calls');
    expect(page).not.toHaveTextContent('can be incomplete');
  });

  it('says the list can be incomplete when older assessments were not read', async () => {
    const page = await renderIn(
      <ProxyConfiguredHostsView hosts={[]} loading={false} partial scanned={1000} />,
    );
    expect(page).toHaveTextContent('No host in the 1000 most recent assessments');
    expect(page).toHaveTextContent('can be incomplete');
  });
});
