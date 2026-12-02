import { afterEach, describe, expect, it, vi } from 'vitest';
import { fleetInvocations } from './proxies';

afterEach(() => vi.unstubAllGlobals());

function stubFetch() {
  const fetchMock = vi.fn(
    async (_url: string) =>
      new Response('{"items":[],"next_cursor":null}', {
        headers: { 'Content-Type': 'application/json' },
      }),
  );
  vi.stubGlobal('fetch', fetchMock);
  return () => new URL(fetchMock.mock.calls[0][0], 'http://x').searchParams;
}

describe('invocation list query', () => {
  it('sends the decision filters as the server names them', async () => {
    const seen = stubFetch();
    await fleetInvocations({ hasDecision: true, decisionRule: 'no-file-writes', cursor: 'c1' });
    const q = seen();
    expect(q.get('has_decision')).toBe('true');
    expect(q.get('decision_rule')).toBe('no-file-writes');
    expect(q.get('cursor')).toBe('c1');
  });

  it('sends has_decision=false, and sends no decision filter when none is chosen', async () => {
    let seen = stubFetch();
    await fleetInvocations({ hasDecision: false });
    expect(seen().get('has_decision')).toBe('false');
    seen = stubFetch();
    await fleetInvocations({});
    expect(seen().has('has_decision')).toBe(false);
    expect(seen().has('decision_rule')).toBe(false);
  });
});
