import { lookup } from 'node:dns/promises';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
// Load the real peer during collection so the request timeout measures I/O.
import { Agent } from 'undici';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { safeFetch, SsrfGuardError, UrlPolicy } from '../src/index.js';

// Integration tests for DNS-pinned mode: real undici (devDependency), real DNS
// resolution of localhost, and a real local HTTP server.

let server: Server;
let port: number;

function pinnedPolicy(overrides: Partial<ConstructorParameters<typeof UrlPolicy>[0]> = {}): UrlPolicy {
  return new UrlPolicy({
    exactHosts: ['localhost'],
    allowedSchemes: ['http'],
    allowedPorts: [port],
    blockPrivateNetworks: false,
    ...overrides,
  });
}

beforeAll(async () => {
  // Use the same address order as the connector and listen only on loopback.
  const addresses = await lookup('localhost', { all: true, verbatim: true });
  const local = addresses[0];
  if (!local || addresses.some(({ address }) => !['127.0.0.1', '::1'].includes(address))) {
    throw new Error('Expected localhost to resolve only to loopback');
  }
  server = createServer((req, res) => {
    if (req.url === '/redirect') {
      res.writeHead(302, { location: `http://localhost:${port}/target` });
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end(`pinned ok:${req.url}`);
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, local.address, () => {
      server.off('error', reject);
      port = (server.address() as AddressInfo).port;
      resolve();
    });
  });
});

afterAll(async () => {
  if (server?.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe('safeFetch with DNS pinning', () => {
  it('fetches through the pinned connector when pinDns is true', async () => {
    const response = await safeFetch(`http://localhost:${port}/data`, pinnedPolicy(), {
      pinDns: true,
    });

    expect(response.status).toBe(200);
    expect(await response.text()).toBe('pinned ok:/data');
  });

  it('pins automatically when undici is available and pinDns is unset', async () => {
    const response = await safeFetch(`http://localhost:${port}/auto`, pinnedPolicy());

    expect(response.status).toBe(200);
    expect(await response.text()).toBe('pinned ok:/auto');
  });

  it('follows redirects through the pinned connector', async () => {
    const response = await safeFetch(`http://localhost:${port}/redirect`, pinnedPolicy(), {
      pinDns: true,
    });

    expect(response.status).toBe(200);
    expect(await response.text()).toBe('pinned ok:/target');
  });

  it('blocks loopback during preflight even when pinning is required', async () => {
    await expect(
      safeFetch(
        `http://localhost:${port}/data`,
        pinnedPolicy({ blockPrivateNetworks: true }),
        { pinDns: true },
      ),
    ).rejects.toSatisfy(
      (error) => error instanceof SsrfGuardError && error.reason === 'blocked_private_ip',
    );
  });

  it('reuses the pinned agent across calls with the same UrlPolicy instance', async () => {
    const policy = pinnedPolicy();
    const dispatch = vi.spyOn(Agent.prototype, 'dispatch');
    try {
      const first = await safeFetch(`http://localhost:${port}/one`, policy, { pinDns: true });
      expect(await first.text()).toBe('pinned ok:/one');
      const second = await safeFetch(`http://localhost:${port}/two`, policy, { pinDns: true });
      expect(await second.text()).toBe('pinned ok:/two');
      expect(dispatch).toHaveBeenCalledTimes(2);
      expect(dispatch.mock.contexts[0]).toBeInstanceOf(Agent);
      expect(dispatch.mock.contexts[1]).toBe(dispatch.mock.contexts[0]);
    } finally {
      dispatch.mockRestore();
    }
  });
});
