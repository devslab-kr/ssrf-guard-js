import { describe, expect, it, vi } from 'vitest';
import { ssrfGuardVitePlugin } from '../src/vite.js';

type ViteHandler = Parameters<
  Parameters<ReturnType<typeof ssrfGuardVitePlugin>['configureServer']>[0]['middlewares']['use']
>[0];

describe('ssrfGuardVitePlugin', () => {
  it('passes through requests without guarded query params', () => {
    let handler!: ViteHandler;
    const plugin = ssrfGuardVitePlugin({ policy: { exactHosts: ['api.example.com'] } });
    plugin.configureServer({
      middlewares: {
        use: (fn) => {
          handler = fn;
        },
      },
    });

    const next = vi.fn();
    const res = { statusCode: 200, setHeader: vi.fn(), end: vi.fn() };
    handler({ url: '/src/main.ts?import' }, res, next);

    expect(next).toHaveBeenCalledOnce();
    expect(res.end).not.toHaveBeenCalled();
  });

  it('blocks guarded query param URLs', () => {
    let handler!: ViteHandler;
    const plugin = ssrfGuardVitePlugin({
      policy: { exactHosts: ['api.example.com'] },
      routes: ['/api/crawl'],
    });
    plugin.configureServer({
      middlewares: {
        use: (fn) => {
          handler = fn;
        },
      },
    });

    const next = vi.fn();
    const res = { statusCode: 200, setHeader: vi.fn(), end: vi.fn() };
    handler({ url: '/api/crawl?url=http://169.254.169.254/latest/meta-data/' }, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.statusCode).toBe(400);
    expect(res.setHeader).toHaveBeenCalledWith('content-type', 'application/json; charset=utf-8');
    expect(res.end).toHaveBeenCalledWith(expect.stringContaining('"error":"ssrf_blocked"'));
  });
});

describe('ssrfGuardVitePlugin route and parameter normalisation', () => {
  function run(url: string, options: Partial<Parameters<typeof ssrfGuardVitePlugin>[0]> = {}) {
    let handler!: ViteHandler;
    ssrfGuardVitePlugin({
      policy: { exactHosts: ['api.example.com'] },
      routes: ['/api/crawl'],
      ...options,
    }).configureServer({
      middlewares: {
        use: (fn) => {
          handler = fn;
        },
      },
    });
    const next = vi.fn();
    const res = { statusCode: 200, setHeader: vi.fn(), end: vi.fn() };
    handler({ url }, res, next);
    return { next, res };
  }

  const bad = 'http://169.254.169.254/latest/meta-data/';

  it.each([
    ['uppercase path', `/API/Crawl?url=${bad}`],
    ['percent-encoded path', `/api/%63rawl?url=${bad}`],
    ['percent-encoded and uppercase', `/%41PI/crawl/sub?url=${bad}`],
    ['duplicate slashes', `//api///crawl?url=${bad}`],
    ['dot segments', `/x/../api/./crawl?url=${bad}`],
    ['encoded dot segments', `/x/%2e%2e/api/crawl?url=${bad}`],
    ['backslash separators', `/api\\crawl?url=${bad}`],
    ['uppercase parameter name', `/api/crawl?URL=${bad}`],
    ['mixed-case parameter name', `/api/crawl?Target=${bad}`],
    ['percent-encoded parameter name', `/api/crawl?%75rl=${bad}`],
    ['a later value of a repeated parameter', `/api/crawl?url=https://api.example.com/&url=${bad}`],
    ['absolute-form request target', `http://dev.local/api/crawl?url=${bad}`],
    ['malformed percent-encoding in the path', `/api/crawl/%zz?url=${bad}`],
  ])('blocks through %s', (_name, url) => {
    const { next, res } = run(url);
    expect(next).not.toHaveBeenCalled();
    expect(res.statusCode).toBe(400);
  });

  it('matches routes configured in a different case', () => {
    const { next } = run(`/api/crawl?url=${bad}`, { routes: ['/API/Crawl'], queryParams: ['URL'] });
    expect(next).not.toHaveBeenCalled();
  });

  it('still passes unguarded routes and clean requests', () => {
    expect(run(`/api/crawler?url=${bad}`).next).toHaveBeenCalledOnce();
    expect(run(`/other?url=${bad}`).next).toHaveBeenCalledOnce();
    expect(run('/API/crawl?URL=https://api.example.com/ok').next).toHaveBeenCalledOnce();
    expect(run(`/api/crawl?other=${bad}`).next).toHaveBeenCalledOnce();
  });
});
