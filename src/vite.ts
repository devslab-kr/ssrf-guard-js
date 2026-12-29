import { UrlPolicy } from './policy.js';
import { guardToolInput } from './tool-input.js';
import type { UrlPolicyOptions } from './types.js';

/**
 * Scans **query parameters only**, and only the names in `queryParams`,
 * on requests whose path falls under one of `routes`. Request bodies,
 * headers, and other parameter names are not read — validate those in the
 * endpoint itself.
 */
export interface ViteSsrfGuardOptions {
  policy: UrlPolicyOptions | UrlPolicy;
  /**
   * Path prefixes to guard. Default `['/']` (every request). Compared
   * case-insensitively after percent-decoding, separator and dot-segment
   * normalisation, so `/API/crawl` and `/api/%63rawl` are guarded with
   * `/api/crawl`.
   */
  routes?: readonly string[];
  /** Parameter names to scan, compared case-insensitively. Default `url`, `target`, `uri`, `href`. */
  queryParams?: readonly string[];
  /** Status for a blocked request. Default `400`. */
  statusCode?: number;
}

export interface ViteConnectRequest {
  url?: string;
}

export interface ViteConnectResponse {
  statusCode: number;
  setHeader(name: string, value: string): void;
  end(body?: string): void;
}

export type ViteConnectNext = () => void;

export interface ViteDevServerLike {
  middlewares: {
    use(handler: (req: ViteConnectRequest, res: ViteConnectResponse, next: ViteConnectNext) => void): void;
  };
}

export interface VitePluginLike {
  name: string;
  configureServer(server: ViteDevServerLike): void;
}

export function ssrfGuardVitePlugin(options: ViteSsrfGuardOptions): VitePluginLike {
  const routes = (options.routes ?? ['/']).map((route) => normalizePath(route) ?? '/');
  const queryParams = new Set(
    (options.queryParams ?? ['url', 'target', 'uri', 'href']).map((name) => name.toLowerCase()),
  );
  const statusCode = options.statusCode ?? 400;
  const urlPolicy = options.policy instanceof UrlPolicy ? options.policy : new UrlPolicy(options.policy);

  return {
    name: 'ssrf-guard-js',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const { path, query } = splitRequestTarget(req.url ?? '/');
        if (!matchesRoute(path, routes)) {
          next();
          return;
        }

        const input: string[] = [];
        for (const [name, value] of new URLSearchParams(query)) {
          if (value && queryParams.has(name.toLowerCase())) input.push(value);
        }

        const violation = guardToolInput(input, urlPolicy);
        if (!violation) {
          next();
          return;
        }

        res.statusCode = statusCode;
        res.setHeader('content-type', 'application/json; charset=utf-8');
        res.end(violation);
      });
    },
  };
}

function splitRequestTarget(target: string): { path: string; query: string } {
  let rest = target;
  const fragment = rest.indexOf('#');
  if (fragment !== -1) rest = rest.slice(0, fragment);
  const question = rest.indexOf('?');
  const query = question === -1 ? '' : rest.slice(question + 1);
  let path = question === -1 ? rest : rest.slice(0, question);
  // Absolute-form target ("GET http://host/path"), as a proxy sends it.
  const absolute = /^[a-z][a-z0-9+.-]*:\/\/[^/]*/i.exec(path);
  if (absolute) path = path.slice(absolute[0].length) || '/';
  return { path, query };
}

/**
 * The path as the most lenient router downstream would read it: decoded,
 * lower-cased, with backslashes and repeated slashes collapsed and dot
 * segments resolved. A guard that matches more strictly than the thing it
 * guards is bypassed by whichever spelling only the router accepts.
 * Returns `null` for a path that does not decode.
 */
function normalizePath(path: string): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return null;
  }
  const segments: string[] = [];
  for (const segment of decoded.toLowerCase().split(/[/\\]+/)) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') segments.pop();
    else segments.push(segment);
  }
  return `/${segments.join('/')}`;
}

function matchesRoute(path: string, routes: readonly string[]): boolean {
  const pathname = normalizePath(path);
  // Undecodable: scan it rather than guess how a router would read it.
  if (pathname === null) return true;
  return routes.some((route) => route === '/' || pathname === route || pathname.startsWith(`${route}/`));
}
