import { describe, expect, it, vi } from 'vitest';
import { guardedFetch, sameSitePolicy, SsrfGuardError, UrlPolicy } from '../src/index.js';
import type { FetchImpl } from '../src/index.js';

// guardedFetch never touches DNS, so unlike safe-fetch.test.ts nothing
// is mocked at the module level — a scripted fetchImpl is the whole
// runtime boundary. That is the point of the API.

function okResponse(body = 'ok'): Response {
  return new Response(body, { status: 200 });
}

function redirectResponse(status: number, location?: string): Response {
  return new Response(null, {
    status,
    headers: location ? { location } : {},
  });
}

function scriptedFetch(
  responses: Response[],
): FetchImpl & { calls: Array<{ url: string; init: RequestInit }> } {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  let i = 0;
  const impl: FetchImpl = async (url, init) => {
    calls.push({ url: url.toString(), init });
    const res = responses[i++];
    if (!res) throw new Error('no more scripted responses');
    return res;
  };
  return Object.assign(impl, { calls });
}

const policy = { exactHosts: ['api.example.com', 'cdn.example.com'], allowedSchemes: ['https'] };

describe('guardedFetch', () => {
  it('fetches an allowlisted URL', async () => {
    const fetchImpl = scriptedFetch([okResponse()]);
    const res = await guardedFetch('https://api.example.com/data', policy, { fetchImpl });
    expect(res.status).toBe(200);
    expect(fetchImpl.calls).toHaveLength(1);
    expect(fetchImpl.calls[0]!.init.redirect).toBe('manual');
  });

  it('fails closed on an empty allowlist', async () => {
    const fetchImpl = scriptedFetch([]);
    await expect(guardedFetch('https://anywhere.example/', {}, { fetchImpl })).rejects.toMatchObject(
      { reason: 'blocked_host' },
    );
    expect(fetchImpl.calls).toHaveLength(0);
  });

  it('follows an allowlisted redirect and revalidates the hop', async () => {
    const fetchImpl = scriptedFetch([
      redirectResponse(302, 'https://cdn.example.com/asset'),
      okResponse(),
    ]);
    const res = await guardedFetch('https://api.example.com/asset', policy, { fetchImpl });
    expect(res.status).toBe(200);
    expect(fetchImpl.calls.map((c) => c.url)).toEqual([
      'https://api.example.com/asset',
      'https://cdn.example.com/asset',
    ]);
  });

  it('blocks a redirect that leaves the allowlist, without fetching it', async () => {
    const fetchImpl = scriptedFetch([redirectResponse(302, 'https://evil.example/steal')]);
    await expect(
      guardedFetch('https://api.example.com/', policy, { fetchImpl }),
    ).rejects.toMatchObject({ reason: 'blocked_redirect' });
    expect(fetchImpl.calls).toHaveLength(1);
  });

  it.each([300, 304, 305, 306, 399])('returns %i with Location as the final response', async (status) => {
    const initial = new Response(status === 304 ? null : 'choices', {
      status,
      headers: { location: '/another' },
    });
    const fetchImpl = scriptedFetch([initial, okResponse()]);
    const onFinalUrl = vi.fn();
    const url = 'https://api.example.com/item';
    const result = await guardedFetch(url, policy, { fetchImpl, onFinalUrl });
    expect(result).toBe(initial);
    expect(await result.text()).toBe(status === 304 ? '' : 'choices');
    expect(fetchImpl.calls).toHaveLength(1);
    expect(onFinalUrl).toHaveBeenCalledOnce();
    expect(String(onFinalUrl.mock.calls[0]![0])).toBe(url);
  });

  it.each([301, 302, 303, 307, 308])('follows %i and handles POST correctly', async (status) => {
    const fetchImpl = scriptedFetch([redirectResponse(status, '/end'), okResponse()]);
    await guardedFetch('https://api.example.com/start', policy, {
      method: 'POST',
      body: 'payload',
      fetchImpl,
    });
    expect(fetchImpl.calls).toHaveLength(2);
    const next = fetchImpl.calls[1]!;
    expect(next.url).toBe('https://api.example.com/end');
    const replay = status === 307 || status === 308;
    expect(next.init.method).toBe(replay ? 'POST' : 'GET');
    expect(next.init.body).toBe(replay ? 'payload' : null);
  });

  it('preserves HEAD across a 303 and returns the final representation metadata', async () => {
    const final = new Response(null, { headers: { 'content-length': '42' } });
    const fetchImpl = scriptedFetch([redirectResponse(303, '/metadata'), final]);
    const result = await guardedFetch('https://api.example.com/start', policy, {
      method: 'HEAD',
      maxBytes: 0,
      fetchImpl,
    });
    expect(fetchImpl.calls.map(({ init }) => init.method)).toEqual(['HEAD', 'HEAD']);
    expect(result).toBe(final);
  });

  it('cancels an invalid redirect and reports a typed error without leaking Location', async () => {
    const cancel = vi.fn();
    const response = new Response(new ReadableStream({ cancel }), {
      status: 302,
      headers: { location: 'https://[invalid/?token=private-value' },
    });
    const fetchImpl = scriptedFetch([response]);
    const onFinalUrl = vi.fn();
    const request = guardedFetch('https://api.example.com/?q=private-value', policy, {
      fetchImpl,
      onFinalUrl,
    });
    await expect(request).rejects.toBeInstanceOf(SsrfGuardError);
    await expect(request).rejects.not.toHaveProperty('cause');
    await expect(request).rejects.toMatchObject({
      reason: 'blocked_redirect',
      message: expect.not.stringContaining('private-value'),
      url: null,
    });
    expect(cancel).toHaveBeenCalledOnce();
    expect(fetchImpl.calls).toHaveLength(1);
    expect(onFinalUrl).not.toHaveBeenCalled();
  });

  it('preserves a transport error without classifying it as a redirect error', async () => {
    const failure = new TypeError('transport failure');
    await expect(
      guardedFetch('https://api.example.com/', policy, {
        fetchImpl: vi.fn().mockRejectedValue(failure),
      }),
    ).rejects.toBe(failure);
  });

  it('strips credentials when a redirect changes origin', async () => {
    const fetchImpl = scriptedFetch([
      redirectResponse(302, 'https://cdn.example.com/asset'),
      okResponse(),
    ]);
    await guardedFetch('https://api.example.com/asset', policy, {
      fetchImpl,
      headers: { authorization: 'Bearer secret', accept: 'text/html' },
    });
    const secondHeaders = new Headers(fetchImpl.calls[1]!.init.headers);
    expect(secondHeaders.get('authorization')).toBeNull();
    expect(secondHeaders.get('accept')).toBe('text/html');
  });

  it('downgrades a 303 POST to GET and drops the body', async () => {
    const fetchImpl = scriptedFetch([
      redirectResponse(303, 'https://api.example.com/next'),
      okResponse(),
    ]);
    await guardedFetch('https://api.example.com/form', policy, {
      fetchImpl,
      method: 'POST',
      body: 'payload',
      headers: { 'content-type': 'text/plain' },
    });
    const second = fetchImpl.calls[1]!;
    expect(second.init.method).toBe('GET');
    expect(second.init.body).toBeNull();
    expect(new Headers(second.init.headers).get('content-type')).toBeNull();
  });

  it('gives up after maxRedirects', async () => {
    const hops = Array.from({ length: 4 }, () =>
      redirectResponse(302, 'https://api.example.com/again'),
    );
    await expect(
      guardedFetch('https://api.example.com/', policy, {
        fetchImpl: scriptedFetch(hops),
        maxRedirects: 2,
      }),
    ).rejects.toMatchObject({ reason: 'blocked_redirect' });
  });

  it('reports the final URL after redirects via onFinalUrl', async () => {
    const fetchImpl = scriptedFetch([
      redirectResponse(302, 'https://cdn.example.com/asset'),
      okResponse(),
    ]);
    let finalUrl: URL | undefined;
    await guardedFetch('https://api.example.com/asset', policy, {
      fetchImpl,
      onFinalUrl: (url) => {
        finalUrl = url;
      },
    });
    expect(finalUrl?.toString()).toBe('https://cdn.example.com/asset');
  });

  it('reports the request URL via onFinalUrl when nothing redirects', async () => {
    const fetchImpl = scriptedFetch([okResponse()]);
    const onFinalUrl = vi.fn();
    await guardedFetch('https://api.example.com/data', policy, { fetchImpl, onFinalUrl });
    expect(onFinalUrl).toHaveBeenCalledOnce();
    expect(String(onFinalUrl.mock.calls[0]![0])).toBe('https://api.example.com/data');
  });

  it('reports the current URL for a redirect status without a location header', async () => {
    const fetchImpl = scriptedFetch([redirectResponse(302)]);
    const onFinalUrl = vi.fn();
    await guardedFetch('https://api.example.com/dangling', policy, { fetchImpl, onFinalUrl });
    expect(onFinalUrl).toHaveBeenCalledOnce();
    expect(String(onFinalUrl.mock.calls[0]![0])).toBe('https://api.example.com/dangling');
  });

  it('does not call onFinalUrl when the fetch is blocked', async () => {
    const fetchImpl = scriptedFetch([redirectResponse(302, 'https://evil.example/steal')]);
    const onFinalUrl = vi.fn();
    await expect(
      guardedFetch('https://api.example.com/', policy, { fetchImpl, onFinalUrl }),
    ).rejects.toMatchObject({ reason: 'blocked_redirect' });
    expect(onFinalUrl).not.toHaveBeenCalled();
  });

  it('accepts a prebuilt UrlPolicy', async () => {
    const fetchImpl = scriptedFetch([okResponse()]);
    const res = await guardedFetch('https://api.example.com/', new UrlPolicy(policy), {
      fetchImpl,
    });
    expect(res.status).toBe(200);
  });
});

describe('sameSitePolicy', () => {
  it('locks the policy to the submitted domain, www stripped', () => {
    expect(sameSitePolicy('https://www.acme.example/about')).toEqual({
      suffixes: ['acme.example'],
    });
    expect(sameSitePolicy(new URL('https://acme.example/'))).toEqual({
      suffixes: ['acme.example'],
    });
  });

  it('lets the crawl reach subdomains but not other sites', async () => {
    const input = 'https://www.acme.example/about';
    const fetchImpl = scriptedFetch([
      redirectResponse(302, 'https://docs.acme.example/about'),
      okResponse(),
    ]);
    await expect(
      guardedFetch(input, sameSitePolicy(input), { fetchImpl }),
    ).resolves.toMatchObject({ status: 200 });

    const escape = scriptedFetch([redirectResponse(302, 'https://not-acme.example/')]);
    await expect(
      guardedFetch(input, sameSitePolicy(input), { fetchImpl: escape }),
    ).rejects.toMatchObject({ reason: 'blocked_redirect' });
  });

  it('merges overrides additively — extra hosts stay reachable', () => {
    const merged = sameSitePolicy('https://acme.example/', {
      suffixes: ['assets.example'],
      allowedSchemes: ['https'],
    });
    expect(merged.suffixes).toEqual(['assets.example', 'acme.example']);
    expect(merged.allowedSchemes).toEqual(['https']);
  });

  it('throws a typed error for unparseable or hostless input', () => {
    expect(() => sameSitePolicy('not a url')).toThrowError(SsrfGuardError);
    expect(() => sameSitePolicy('not a url')).toThrowError(/Invalid URL/);
  });
});

// A leading `www.` used to be stripped unconditionally and the remainder
// added as a suffix, so the "site" of https://www.com/ was every .com host.
describe('sameSitePolicy never widens to a public suffix', () => {
  it('does not strip www. down to a bare TLD', () => {
    const policy = sameSitePolicy('https://www.com/');
    expect(policy.suffixes ?? []).not.toContain('com');
    const urlPolicy = new UrlPolicy(policy);
    expect(urlPolicy.check('https://www.com/').allowed).toBe(true);
    expect(urlPolicy.check('https://evil.com/').allowed).toBe(false);
    expect(urlPolicy.check('https://anything.else.com/').allowed).toBe(false);
  });

  it.each([
    ['https://www.co.uk/', 'co.uk', 'https://evil.co.uk/'],
    ['https://www.com.au/', 'com.au', 'https://evil.com.au/'],
    ['https://www.ac.kr/', 'ac.kr', 'https://evil.ac.kr/'],
    ['https://co.jp/', 'co.jp', 'https://evil.co.jp/'],
    ['https://www.gov.uk/', 'gov.uk', 'https://other.gov.uk/'],
  ])('falls back to exact hosts for %s', (input, suffix, other) => {
    const policy = sameSitePolicy(input);
    expect(policy.suffixes ?? []).not.toContain(suffix);
    const urlPolicy = new UrlPolicy(policy);
    expect(urlPolicy.check(input).allowed).toBe(true);
    // The apex and www. peers of the submitted host, and nothing else.
    expect(urlPolicy.check(`https://${suffix}/`).allowed).toBe(true);
    expect(urlPolicy.check(`https://www.${suffix}/`).allowed).toBe(true);
    expect(urlPolicy.check(other).allowed).toBe(false);
  });

  it('keeps the whole registered domain for an ordinary site under a country TLD', () => {
    expect(sameSitePolicy('https://www.bbc.co.uk/news')).toEqual({ suffixes: ['bbc.co.uk'] });
    expect(sameSitePolicy('https://www.example.de/')).toEqual({ suffixes: ['example.de'] });
    expect(sameSitePolicy('https://docs.acme.example/')).toEqual({ suffixes: ['docs.acme.example'] });
  });

  it('keeps caller-supplied exact hosts when it falls back', () => {
    const policy = sameSitePolicy('https://www.co.uk/', { exactHosts: ['cdn.example.net'] });
    expect(policy.exactHosts).toEqual(['cdn.example.net', 'www.co.uk', 'co.uk']);
  });

  it.each([
    ['http://localhost:3000/', 'blocked_host'],
    ['http://intranet/', 'blocked_host'],
    ['https://db.internal/', 'blocked_host'],
    ['https://printer.local/', 'blocked_host'],
    ['https://app.localhost/', 'blocked_host'],
    ['https://router.home.arpa/', 'blocked_host'],
    ['http://10.0.0.5/', 'blocked_ip_literal'],
    ['http://203.0.113.5/', 'blocked_ip_literal'],
    ['http://[::1]/', 'blocked_ip_literal'],
    ['http://2130706433/', 'blocked_ip_literal'],
  ])('refuses to treat %s as a site', (input, reason) => {
    expect(() => sameSitePolicy(input)).toThrowError(SsrfGuardError);
    expect(() => sameSitePolicy(input)).toThrowError(expect.objectContaining({ reason }));
  });
});
