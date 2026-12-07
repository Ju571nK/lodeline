import { useEffect, useMemo } from 'react';
import { type EventsPage, type EventWithTriage, fleetEvents } from '@/api/fleet';
import { fleetProxies, type ProxiesPage, type ProxySummary } from '@/api/proxies';
import { hostsConfiguredFor } from '@/lib/proxyLink';
import { usePagedFleet } from './usePagedFleet';

/** Most proxies or assessment events read to find a link; past it the list says it is partial. */
export const MAX_LINK_ROWS = 1000;

const proxyItems = (page: ProxiesPage) => page.items;
const proxyID = (p: ProxySummary) => p.proxy_id;
const eventRows = (page: EventsPage) => page.events;
const eventID = (e: EventWithTriage) => `${e.host_id}:${e.event_id}`;

/** Reads pages until `rows` reaches the cap or the list ends. */
function useDrain(p: {
  rows: unknown[];
  hasMore: boolean;
  isFetching: boolean;
  error: unknown;
  cursorRepeated: boolean;
  loadMore: () => unknown;
}) {
  const { rows, hasMore, isFetching, error, cursorRepeated, loadMore } = p;
  useEffect(() => {
    if (hasMore && !isFetching && !error && !cursorRepeated && rows.length < MAX_LINK_ROWS)
      void loadMore();
  }, [rows.length, hasMore, isFetching, error, cursorRepeated, loadMore]);
}

/** Registered proxies with the fields a link needs. A read the server refuses is an `error`. */
export function useProxyDirectory(enabled: boolean) {
  const q = usePagedFleet(
    ['proxies', 'link-directory'],
    (cursor, signal) => fleetProxies({ limit: 200, cursor }, signal),
    proxyItems,
    proxyID,
    { enabled },
  );
  useDrain(q);
  return { proxies: q.rows, error: q.error, loading: q.isPending && enabled };
}

/** Hosts whose latest assessment names `clientOrigin`, from the most recent assessment events. */
export function useHostsConfiguredFor(clientOrigin: string | undefined) {
  const q = usePagedFleet(
    ['fleet', 'link-assessments'],
    (cursor, signal) =>
      fleetEvents({ limit: 100, evidence_kind: ['ai_guard_risk_assessed'], cursor }, signal),
    eventRows,
    eventID,
    { enabled: !!clientOrigin },
  );
  useDrain(q);
  const hosts = useMemo(
    () => (clientOrigin ? hostsConfiguredFor(clientOrigin, q.rows) : []),
    [clientOrigin, q.rows],
  );
  return {
    hosts,
    error: q.error,
    loading: q.isPending && !!clientOrigin,
    partial: q.hasMore && q.rows.length >= MAX_LINK_ROWS,
    scanned: q.rows.length,
  };
}
