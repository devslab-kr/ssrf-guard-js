import { lookup } from 'node:dns/promises';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// Counts constructions of the pinned agent. The documented call shape,
// `safeFetch(url, { exactHosts: [...] })`, builds a new UrlPolicy every
// time; an agent cached per policy instance was therefore never reused,
// and each one kept its own connection pool open.
const constructed: unknown[] = [];
const dispatchers: unknown[] = [];

vi.mock('node:dns/promises', () => ({ lookup: vi.fn() }));

vi.mock('undici', () => {
  class Agent {
    constructor(options: unknown) {
      constructed.push(options);
    }
  }
  return {
    Agent,
    fetch: async (_url: URL, init: { dispatcher?: unknown }) => {
      dispatchers.push(init.dispatcher);
      return new Response('ok');
    },
  };
});

const { safeFetch, UrlPolicy } = await import('../src/index.js');

beforeEach(() => {
  vi.mocked(lookup).mockResolvedValue([{ address: '93.184.216.34', family: 4 }] as never);
});

afterEach(() => {
  dispatchers.length = 0;
});

describe('safeFetch pinned agent reuse', () => {
  it('builds one agent for repeated calls that pass plain policy options', async () => {
    const before = constructed.length;
    for (let i = 0; i < 5; i += 1) {
      await safeFetch(`https://api.example.com/${i}`, { exactHosts: ['api.example.com'] });
    }
    await safeFetch('https://cdn.example.com/x', { suffixes: ['example.com'], allowedSchemes: ['https'] });
    await safeFetch('https://api.example.com/y', new UrlPolicy({ exactHosts: ['api.example.com'] }));

    expect(constructed.length - before).toBeLessThanOrEqual(1);
    expect(dispatchers).toHaveLength(7);
    expect(new Set(dispatchers).size).toBe(1);
    expect(dispatchers[0]).toBeDefined();
  });

  it('keeps a separate agent for policies that allow private networks', async () => {
    const strict = { exactHosts: ['api.example.com'] };
    const open = { exactHosts: ['api.example.com'], blockPrivateNetworks: false };

    await safeFetch('https://api.example.com/a', strict);
    await safeFetch('https://api.example.com/b', open);
    await safeFetch('https://api.example.com/c', open);
    await safeFetch('https://api.example.com/d', strict);

    expect(dispatchers[0]).not.toBe(dispatchers[1]);
    expect(dispatchers[1]).toBe(dispatchers[2]);
    expect(dispatchers[3]).toBe(dispatchers[0]);
    expect(constructed.length).toBe(2);
  });
});

describe('safeFetch DNS answers it cannot classify', () => {
  it('blocks an answer that is not an IP address instead of treating it as public', async () => {
    vi.mocked(lookup).mockResolvedValue([{ address: 'not-an-address', family: 4 }] as never);
    await expect(
      safeFetch('https://api.example.com/', { exactHosts: ['api.example.com'] }),
    ).rejects.toMatchObject({ reason: 'blocked_private_ip' });
    expect(dispatchers).toHaveLength(0);
  });
});
