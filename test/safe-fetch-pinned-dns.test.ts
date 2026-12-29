import type { LookupAddress } from 'node:dns';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { safeFetch, SsrfGuardError } from '../src/index.js';

const { lookup, transport } = vi.hoisted(() => ({
  lookup: vi.fn<() => Promise<LookupAddress[]>>(),
  transport: vi.fn(),
}));

vi.mock('node:dns/promises', () => ({ lookup }));

// Exercise the real connector callback with DNS answers independent of the
// preflight. No network fallback, even if the guard accepts a test address.
type Connect = {
  lookup: (
    host: string,
    options: { all: true; family: number },
    callback: (error: Error | null, addresses?: LookupAddress[]) => void,
  ) => void;
};

vi.mock('undici', () => {
  class Agent {
    constructor(readonly options: { connect: Connect }) {}
  }
  return {
    Agent,
    fetch(url: URL, { dispatcher }: { dispatcher: Agent }) {
      transport();
      return new Promise<Response>((resolve, reject) => {
        dispatcher.options.connect.lookup(url.hostname, { all: true, family: 4 }, (error, ips) => {
          if (error) reject(new TypeError('fetch failed', { cause: error }));
          else resolve(Response.json(ips));
        });
      });
    },
  };
});

const url = 'https://api.example.test/';
const policy = { exactHosts: ['api.example.test'] };
const publicIp = { address: '8.8.8.8', family: 4 };
const blocked = [
  '64:ff9b::a00:1',
  '64:ff9b:1:1234::808:808',
  '2001:0:808:808::80ff:fffe',
  '::a00:1',
  '::ffff:a00:1',
  '2002:a00:1::',
];

beforeEach(() => {
  lookup.mockReset();
  transport.mockClear();
});

describe('safeFetch DNS validation with pinning', () => {
  it.each(blocked)('blocks %s during preflight even with auto-pinning', async (address) => {
    lookup.mockResolvedValue([publicIp, { address, family: 6 }]);
    await expect(safeFetch(url, policy)).rejects.toMatchObject({ reason: 'blocked_private_ip' });
    expect(transport).not.toHaveBeenCalled();
  });

  it.each(blocked)('rejects %s at connect time before filtering by family', async (address) => {
    lookup
      .mockResolvedValueOnce([publicIp])
      .mockResolvedValueOnce([publicIp, { address, family: 6 }]);
    await expect(safeFetch(url, policy, { pinDns: true })).rejects.toSatisfy(
      (error) => error instanceof SsrfGuardError && error.reason === 'blocked_private_ip',
    );
    expect(transport).toHaveBeenCalledOnce();
    expect(lookup).toHaveBeenCalledTimes(2);
  });

  it('pins a public translated address when only IPv6 is available', async () => {
    const translated = { address: '64:ff9b::808:808', family: 6 };
    lookup.mockResolvedValue([translated]);
    const response = await safeFetch(url, policy, { pinDns: true });
    expect(await response.json()).toEqual([translated]);
    expect(lookup).toHaveBeenCalledTimes(2);
  });

  it('honours an explicit private-network opt-out in both layers', async () => {
    const local = { address: '64:ff9b:1::1', family: 6 };
    lookup.mockResolvedValue([local]);
    const response = await safeFetch(url, { ...policy, blockPrivateNetworks: false }, { pinDns: true });
    expect(await response.json()).toEqual([local]);
    expect(lookup).toHaveBeenCalledOnce();
  });
});
