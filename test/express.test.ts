import { describe, expect, it, vi } from 'vitest';
import { createExpressUrlGuard } from '../src/index.js';

describe('createExpressUrlGuard', () => {
  it('calls next when request URLs are allowed', () => {
    const middleware = createExpressUrlGuard({ exactHosts: ['api.example.com'] });
    const next = vi.fn();
    const res = { status: vi.fn(() => ({ json: vi.fn() })) };

    middleware({ body: { url: 'https://api.example.com/data' } }, res, next);

    expect(next).toHaveBeenCalledOnce();
    expect(res.status).not.toHaveBeenCalled();
  });

  it('returns a structured 400 when a blocked URL uses an uppercase scheme', () => {
    const middleware = createExpressUrlGuard({ exactHosts: ['api.example.com'] });
    const json = vi.fn();
    const res = { status: vi.fn(() => ({ json })) };
    const next = vi.fn();

    middleware({ body: { url: 'HTTP://169.254.169.254/latest/meta-data/' } }, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({
        error: 'ssrf_blocked',
        reason: 'blocked_ip_literal',
      }),
    );
  });

  it('returns a structured 400 when request body contains a blocked URL', () => {
    const middleware = createExpressUrlGuard({ exactHosts: ['api.example.com'] });
    const json = vi.fn();
    const res = { status: vi.fn(() => ({ json })) };
    const next = vi.fn();

    middleware({ body: { url: 'http://169.254.169.254/latest/meta-data/' } }, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({
        error: 'ssrf_blocked',
        reason: 'blocked_ip_literal',
      }),
    );
  });
});

// express.text() and express.raw() hand the handler an unparsed body. A
// handler that JSON.parses it reads URLs the tree walk never saw.
describe('createExpressUrlGuard with unparsed bodies', () => {
  function run(req: Parameters<ReturnType<typeof createExpressUrlGuard>>[0]) {
    const middleware = createExpressUrlGuard({ exactHosts: ['api.example.com'] });
    const json = vi.fn();
    const res = { status: vi.fn(() => ({ json })) };
    const next = vi.fn();
    middleware(req, res, next);
    return { next, res, json };
  }

  const evil = JSON.stringify({ job: { target: 'http://169.254.169.254/latest/' } });

  it('parses a string body as JSON before scanning it', () => {
    const { next, res } = run({ body: evil });
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
  });

  it('decodes a Buffer body and scans it', () => {
    const { next, res } = run({ body: Buffer.from(evil) });
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
  });

  it('scans urlencoded pairs in a string body, every value of a repeated key', () => {
    const { next } = run({ body: 'target=https%3A%2F%2Fapi.example.com%2F&target=http%3A%2F%2F10.0.0.5%2F' });
    expect(next).not.toHaveBeenCalled();
  });

  it('scans every value of a repeated query parameter', () => {
    const { next } = run({ query: { url: ['https://api.example.com/ok', 'http://10.0.0.5/'] } });
    expect(next).not.toHaveBeenCalled();
  });

  it('lets clean unparsed bodies through', () => {
    expect(run({ body: JSON.stringify({ url: 'https://api.example.com/ok' }) }).next).toHaveBeenCalledOnce();
    expect(run({ body: 'plain notes, nothing else' }).next).toHaveBeenCalledOnce();
    expect(run({ body: Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]) }).next).toHaveBeenCalledOnce();
  });
});

describe('createExpressUrlGuard — JSON text declared as JSON', () => {
  const middleware = createExpressUrlGuard({ exactHosts: ['api.example.com'] });
  function run(req: Parameters<typeof middleware>[0]) {
    const json = vi.fn();
    const res = { status: vi.fn(() => ({ json })) };
    const next = vi.fn();
    middleware(req, res, next);
    return next;
  }
  const nested = JSON.stringify({
    url: 'https://api.example.com/login?next=1&redirect_uri=https%3A%2F%2Fapp.other.com%2Fcb',
  });

  it('allows an allowed URL whose query carries another URL (express.raw / express.text on JSON)', () => {
    const headers = { 'content-type': 'application/json; charset=utf-8' };
    expect(run({ headers, body: nested })).toHaveBeenCalledOnce();
    expect(run({ headers, body: Buffer.from(nested) })).toHaveBeenCalledOnce();
    // Same value once parsed, as before.
    expect(run({ headers, body: JSON.parse(nested) })).toHaveBeenCalledOnce();
  });

  it('keeps the form reading when the type is not declared JSON', () => {
    const attack = JSON.stringify({ a: 'x&u=http://169.254.169.254/&z=' });
    expect(run({ body: attack })).not.toHaveBeenCalled();
    expect(run({ headers: { 'content-type': 'text/plain' }, body: attack })).not.toHaveBeenCalled();
    expect(run({ headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: attack })).not.toHaveBeenCalled();
  });

  it('still scans the JSON tree of a declared-JSON string body', () => {
    const headers = { 'content-type': 'application/json' };
    expect(run({ headers, body: JSON.stringify({ url: 'http://169.254.169.254/' }) })).not.toHaveBeenCalled();
    // Only an object or array drops the pair reading; a JSON string keeps it.
    expect(run({ headers, body: JSON.stringify('x&u=http://169.254.169.254/') })).not.toHaveBeenCalled();
    expect(run({ headers, body: 'u=http%3A%2F%2F169.254.169.254%2F' })).not.toHaveBeenCalled();
  });
});
