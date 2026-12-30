import { Hono } from 'hono';
import { describe, expect, it } from 'vitest';
import { createHonoUrlGuard } from '../src/hono.js';

/**
 * hono.test.ts drives the middleware through a fake context shaped like
 * the interface it declares. That proves the middleware does what it
 * says — and nothing about whether the interface matches Hono.
 *
 * This file runs it inside real Hono. The distinction is not academic:
 * 0.6.1 was a security bug that every test passed through, because the
 * suite only ever ran where the assumed hook existed (JS-016). The
 * assumptions being checked here are the same kind:
 *
 *   - `c.req.header('content-type')` returns the header
 *   - `c.req.json()` / `parseBody()` resolve the body
 *   - a parsed body is CACHED, so reading it in middleware does not
 *     consume it and the handler can still read it
 *   - returning `c.json(...)` from middleware short-circuits the route
 *   - `c.req.param()` with no argument returns every path param
 */

const policy = { exactHosts: ['api.example.com'], allowedSchemes: ['https'] };

function buildApp() {
  const app = new Hono();

  app.post('/crawl', createHonoUrlGuard(policy), async (c) => {
    // If the middleware consumed the body, this throws and the test fails.
    const body = await c.req.json();
    return c.json({ ok: true, echoed: body });
  });

  app.post('/form', createHonoUrlGuard(policy), async (c) => {
    const body = await c.req.parseBody();
    return c.json({ ok: true, echoed: body });
  });

  app.get('/fetch', createHonoUrlGuard(policy), (c) => c.json({ ok: true }));

  app.get('/proxy/:target', createHonoUrlGuard(policy, { params: true }), (c) =>
    c.json({ ok: true }),
  );

  return app;
}

describe('createHonoUrlGuard against real Hono', () => {
  it('lets a clean JSON request through, and the handler can still read the body', async () => {
    const res = await buildApp().request('/crawl', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://api.example.com/data', note: 'fine' }),
    });

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      ok: true,
      echoed: { url: 'https://api.example.com/data', note: 'fine' },
    });
  });

  it('blocks a metadata URL nested in the JSON body', async () => {
    const res = await buildApp().request('/crawl', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      // https, so the scheme check passes and the IP-literal guard is
      // what actually fires — otherwise this asserts nothing about the
      // interesting half of the policy.
      body: JSON.stringify({ job: { steps: [{ target: 'https://169.254.169.254/latest/' }] } }),
    });

    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'ssrf_blocked', reason: 'blocked_ip_literal' });
  });

  it('blocks a bad URL in the query string', async () => {
    const res = await buildApp().request('/fetch?url=http://127.0.0.1:8080/admin');
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'ssrf_blocked' });
  });

  it('lets a clean query through', async () => {
    const res = await buildApp().request('/fetch?url=https://api.example.com/ok');
    expect(res.status).toBe(200);
  });

  it('scans a urlencoded form body, and the handler can still read it', async () => {
    const app = buildApp();

    const blocked = await app.request('/form', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ target: 'https://evil.example/steal' }).toString(),
    });
    expect(blocked.status).toBe(400);

    const clean = await app.request('/form', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ target: 'https://api.example.com/ok' }).toString(),
    });
    expect(clean.status).toBe(200);
    expect(await clean.json()).toEqual({
      ok: true,
      echoed: { target: 'https://api.example.com/ok' },
    });
  });

  it('reads path params when asked to', async () => {
    const res = await buildApp().request(
      `/proxy/${encodeURIComponent('http://169.254.169.254/latest/')}`,
    );
    expect(res.status).toBe(400);
  });

  it('does not read a multipart body', async () => {
    const form = new FormData();
    form.set('url', 'http://169.254.169.254/latest/');

    // Deliberately reaches the handler: multipart is out of scope for the
    // guard, and the route owns that decision.
    const res = await buildApp().request('/crawl', { method: 'POST', body: form });
    expect(res.status).not.toBe(400);
  });

  it('does not 500 on a malformed JSON body', async () => {
    const res = await buildApp().request('/crawl', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{not json',
    });
    expect(res.status).not.toBe(400);
    expect(res.status).toBeLessThan(600);
  });
});

// The guard used to pick a parser from the declared Content-Type and skip
// everything else. Hono's `c.req.json()` does not look at the header, so
// the same JSON under another label reached the handler unscanned.
describe('createHonoUrlGuard — bodies are scanned whatever they are labelled', () => {
  const evil = JSON.stringify({ job: { target: 'https://169.254.169.254/latest/' } });

  it.each([
    ['text/plain', { 'content-type': 'text/plain' }],
    ['application/octet-stream', { 'content-type': 'application/octet-stream' }],
    ['a misspelled JSON type', { 'content-type': 'application/jsno' }],
    ['text/json', { 'content-type': 'text/json; charset=utf-8' }],
  ] as Array<[string, Record<string, string>]>)('blocks a JSON body sent as %s', async (_name, headers) => {
    const res = await buildApp().request('/crawl', { method: 'POST', headers, body: evil });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'ssrf_blocked', reason: 'blocked_ip_literal' });
  });

  it('blocks a JSON body sent with no Content-Type at all', async () => {
    const res = await buildApp().request(
      new Request('http://localhost/crawl', {
        method: 'POST',
        body: new TextEncoder().encode(evil),
      }),
    );
    expect(res.status).toBe(400);
  });

  it('still hands the body to the handler after scanning it under any label', async () => {
    const res = await buildApp().request('/crawl', {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: JSON.stringify({ url: 'https://api.example.com/data' }),
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, echoed: { url: 'https://api.example.com/data' } });
  });

  it('blocks urlencoded pairs sent under another label, and a body that is just a URL', async () => {
    const app = new Hono();
    app.post('/raw', createHonoUrlGuard(policy), async (c) => c.text(await c.req.text()));

    const pairs = await app.request('/raw', {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: 'note=hi&target=https%3A%2F%2Fevil.example%2Fsteal',
    });
    expect(pairs.status).toBe(400);

    const bare = await app.request('/raw', {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: 'http://169.254.169.254/latest/',
    });
    expect(bare.status).toBe(400);

    const clean = await app.request('/raw', {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: 'just some notes',
    });
    expect(clean.status).toBe(200);
    expect(await clean.text()).toBe('just some notes');
  });

  it('scans the body when an earlier middleware already consumed it', async () => {
    const app = new Hono();
    app.use('*', async (c, next) => {
      await c.req.json().catch(() => undefined);
      await next();
    });
    app.post('/crawl', createHonoUrlGuard(policy), async (c) => c.json(await c.req.json()));

    const res = await app.request('/crawl', {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: evil,
    });
    expect(res.status).toBe(400);
  });
});

describe('createHonoUrlGuard — repeated keys', () => {
  it('scans every value of a repeated query parameter', async () => {
    const app = buildApp();
    const ok = encodeURIComponent('https://api.example.com/ok');
    const bad = encodeURIComponent('http://169.254.169.254/latest/');

    expect((await app.request(`/fetch?url=${ok}&url=${bad}`)).status).toBe(400);
    expect((await app.request(`/fetch?url=${bad}&url=${ok}`)).status).toBe(400);
    expect((await app.request(`/fetch?url=${ok}&url=${ok}`)).status).toBe(200);
  });

  it('scans every value of a repeated form field', async () => {
    const app = buildApp();
    const form = (first: string, second: string) =>
      app.request('/form', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: `target=${encodeURIComponent(first)}&target=${encodeURIComponent(second)}`,
      });

    expect((await form('https://evil.example/steal', 'https://api.example.com/ok')).status).toBe(400);
    expect((await form('https://api.example.com/ok', 'https://evil.example/steal')).status).toBe(400);
    expect((await form('https://api.example.com/ok', 'https://api.example.com/ok')).status).toBe(200);
  });
});

describe('createHonoUrlGuard — body size bound and unscannable bodies', () => {
  const padded = (bytes: number) => JSON.stringify({ pad: 'x'.repeat(bytes), url: 'http://169.254.169.254/' });

  it('rejects a body over maxBodyBytes with 413 instead of passing it unscanned', async () => {
    const app = new Hono();
    let reached = false;
    app.post('/crawl', createHonoUrlGuard(policy, { maxBodyBytes: 1024 }), (c) => {
      reached = true;
      return c.json({ ok: true });
    });

    const declared = await app.request('/crawl', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: padded(4096),
    });
    expect(declared.status).toBe(413);
    expect(await declared.json()).toMatchObject({ error: 'ssrf_unscannable_body', reason: 'body_too_large' });

    // No Content-Length to consult: the limit has to hold while reading.
    const chunk = new TextEncoder().encode(padded(4096));
    const streamed = await app.request(
      new Request('http://localhost/crawl', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(chunk.slice(0, 2000));
            controller.enqueue(chunk.slice(2000));
            controller.close();
          },
        }),
        duplex: 'half',
      } as RequestInit),
    );
    expect(streamed.status).toBe(413);
    expect(reached).toBe(false);
  });

  it('applies a default bound of 1 MiB', async () => {
    const app = new Hono();
    app.post('/crawl', createHonoUrlGuard(policy), (c) => c.json({ ok: true }));
    const under = await app.request('/crawl', { method: 'POST', body: JSON.stringify({ pad: 'x'.repeat(900_000) }) });
    expect(under.status).toBe(200);
    const over = await app.request('/crawl', { method: 'POST', body: padded(1_100_000) });
    expect(over.status).toBe(413);
  });

  it('lets an oversized body through only when asked to', async () => {
    const app = new Hono();
    app.post(
      '/upload',
      createHonoUrlGuard(policy, { maxBodyBytes: 1024, oversizedBody: 'pass' }),
      async (c) => c.json({ bytes: (await c.req.arrayBuffer()).byteLength }),
    );
    const body = 'x'.repeat(5000);
    const res = await app.request('/upload', { method: 'POST', body });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ bytes: 5000 });
  });

  it('rejects multipart with 415 when rejectUnscannableBodies is set', async () => {
    const app = new Hono();
    app.post('/crawl', createHonoUrlGuard(policy, { rejectUnscannableBodies: true }), (c) => c.json({ ok: true }));
    const form = new FormData();
    form.set('url', 'http://169.254.169.254/latest/');

    const res = await app.request('/crawl', { method: 'POST', body: form });
    expect(res.status).toBe(415);
    expect(await res.json()).toMatchObject({ error: 'ssrf_unscannable_body', reason: 'unsupported_media_type' });

    const json = await app.request('/crawl', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://api.example.com/ok' }),
    });
    expect(json.status).toBe(200);
  });

  it('rejects an invalid maxBodyBytes up front', () => {
    expect(() => createHonoUrlGuard(policy, { maxBodyBytes: Number.NaN })).toThrow(TypeError);
    expect(() => createHonoUrlGuard(policy, { maxBodyBytes: -1 })).toThrow(TypeError);
  });

  it('does not touch the body of a request that has none', async () => {
    const res = await buildApp().request('/fetch?url=https://api.example.com/ok');
    expect(res.status).toBe(200);
  });
});

// `multipart/form-data` is the one label the guard does not scan under.
// The label is the client's, so it only counts when the body really is
// multipart: otherwise `c.req.json()` parses it like any other body.
describe('createHonoUrlGuard — the multipart label alone does not switch scanning off', () => {
  const evil = JSON.stringify({ url: 'https://169.254.169.254/latest' });

  function jsonApp(options?: Parameters<typeof createHonoUrlGuard>[1]) {
    const app = new Hono();
    app.post('/j', createHonoUrlGuard(policy, options), async (c) => c.json({ got: await c.req.json() }));
    app.post('/t', createHonoUrlGuard(policy, options), async (c) => c.text(await c.req.text()));
    app.post('/f', createHonoUrlGuard(policy, options), async (c) =>
      c.json({ got: [...(await c.req.formData()).entries()] }),
    );
    return app;
  }

  it.each([
    'multipart/form-data',
    'multipart/form-data; boundary=x',
    'Multipart/Form-Data; boundary="x"',
    'text/plain, multipart/form-data; boundary=x',
  ])('blocks a JSON body labelled %s', async (contentType) => {
    const res = await jsonApp().request('/j', {
      method: 'POST',
      headers: { 'content-type': contentType },
      body: evil,
    });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'ssrf_blocked', reason: 'blocked_ip_literal' });
  });

  it('blocks form pairs and a bare URL under the multipart label', async () => {
    const send = (body: string) =>
      jsonApp().request('/t', {
        method: 'POST',
        headers: { 'content-type': 'multipart/form-data; boundary=x' },
        body,
      });
    expect((await send('note=hi&target=http%3A%2F%2F169.254.169.254%2F')).status).toBe(400);
    expect((await send('http://169.254.169.254/latest/')).status).toBe(400);
    // The boundary appearing later in the body does not make it multipart.
    expect((await send('{"url":"http://169.254.169.254/","pad":"\\r\\n--x\\r\\n"}')).status).toBe(400);
    // Nor does a prefix that only resembles the delimiter line.
    expect((await send('--xy\r\n&u=http://169.254.169.254/')).status).toBe(400);
    expect((await send('--x &u=http://169.254.169.254/')).status).toBe(400);
  });

  it('applies the size bound to a non-multipart body under the multipart label', async () => {
    const body = JSON.stringify({ pad: 'x'.repeat(4096), url: 'http://169.254.169.254/' });
    const res = await jsonApp({ maxBodyBytes: 1024 }).request('/j', {
      method: 'POST',
      headers: { 'content-type': 'multipart/form-data; boundary=x' },
      body,
    });
    expect(res.status).toBe(413);
  });

  it('still passes a real multipart body, over the size bound too, and the handler can read it', async () => {
    const app = jsonApp({ maxBodyBytes: 1024 });
    const form = new FormData();
    form.set('url', 'http://169.254.169.254/latest/');
    form.set('file', new Blob(['x'.repeat(8192)]), 'upload.bin');

    const res = await app.request('/f', { method: 'POST', body: form });
    expect(res.status).toBe(200);
    const { got } = (await res.json()) as { got: Array<[string, unknown]> };
    expect(got[0]).toEqual(['url', 'http://169.254.169.254/latest/']);
  });

  const multipartBody = '--b\r\nContent-Disposition: form-data; name="url"\r\n\r\nhttp://169.254.169.254/\r\n--b--\r\n';

  it('refuses multipart named in any element of a comma-joined Content-Type', async () => {
    const app = jsonApp({ rejectUnscannableBodies: true });
    for (const contentType of [
      'multipart/form-data; boundary=b',
      'text/plain, multipart/form-data; boundary=b',
      'multipart/form-data; boundary=b, text/plain',
      'TEXT/PLAIN,Multipart/Form-Data;boundary=b',
    ]) {
      const res = await app.request('/f', {
        method: 'POST',
        headers: { 'content-type': contentType },
        body: multipartBody,
      });
      expect(res.status, contentType).toBe(415);
    }
  });
});

describe('createHonoUrlGuard — JSON text is not re-read as form pairs when it is declared JSON', () => {
  const nested = JSON.stringify({
    url: 'https://api.example.com/login?next=1&redirect_uri=https%3A%2F%2Fapp.other.com%2Fcb',
  });

  it('allows an allowed URL whose query carries another URL', async () => {
    for (const contentType of ['application/json', 'application/vnd.api+json; charset=utf-8']) {
      const res = await buildApp().request('/crawl', {
        method: 'POST',
        headers: { 'content-type': contentType },
        body: nested,
      });
      expect(res.status, contentType).toBe(200);
      expect(await res.json()).toEqual({ ok: true, echoed: JSON.parse(nested) });
    }
  });

  // The form reading cannot be dropped for every JSON body: Hono's
  // parseBody() parses by the declared type, and reads a pair out of a
  // JSON string.
  it('still reads JSON text as form pairs when the declared type lets a form parser run', async () => {
    const app = new Hono();
    let seen: unknown;
    app.post('/form', createHonoUrlGuard(policy), async (c) => {
      seen = (await c.req.parseBody()).u;
      return c.json({ ok: true });
    });
    const body = JSON.stringify({ a: 'x&u=http://169.254.169.254/&z=' });

    for (const contentType of [
      'application/x-www-form-urlencoded',
      'application/json, application/x-www-form-urlencoded',
    ]) {
      const res = await app.request('/form', {
        method: 'POST',
        headers: { 'content-type': contentType },
        body,
      });
      expect(res.status, contentType).toBe(400);
    }
    expect(seen).toBeUndefined();

    // What the handler would have read, had the guard skipped the form reading.
    const unguarded = new Hono();
    unguarded.post('/form', async (c) => c.json({ u: (await c.req.parseBody()).u }));
    const res = await unguarded.request('/form', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body,
    });
    expect(await res.json()).toEqual({ u: 'http://169.254.169.254/' });
  });
});
