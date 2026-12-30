import { bodyTextCandidates, decodeBodyBytes } from './body-scan.js';
import { guardToolInput } from './tool-input.js';
import type { UrlPolicyOptions } from './types.js';
import { UrlPolicy } from './policy.js';

export interface MinimalExpressRequest {
  /** Read for `content-type` only, to interpret an unparsed body. */
  headers?: Record<string, unknown>;
  body?: unknown;
  query?: unknown;
  params?: unknown;
}

export interface MinimalExpressResponse {
  status(code: number): {
    json(body: unknown): unknown;
  };
}

export type MinimalExpressNext = (error?: unknown) => void;

export interface ExpressGuardOptions {
  /** Scan `req.body`. Default `true`. */
  body?: boolean;
  /** Scan `req.query`, every value of a repeated parameter. Default `true`. */
  query?: boolean;
  /** Scan `req.params`. Default `false`. */
  params?: boolean;
  /** Status for a blocked request. Default `400`. */
  statusCode?: number;
}

/**
 * Scans what the body parsers ahead of it produced. That is the same
 * value the handler reads, so the declared `Content-Type` cannot steer a
 * body around the guard the way it could if the guard parsed for itself:
 *
 * - a parsed body (`express.json()`, `express.urlencoded()`) is walked
 *   as a tree;
 * - an unparsed one — a string from `express.text()`, a `Buffer` from
 *   `express.raw()` — is additionally read as JSON and as urlencoded
 *   pairs, because a handler that receives text can parse it. The pair
 *   reading is skipped only for a JSON object or array whose
 *   `Content-Type` is a JSON type (`express.raw({ type: 'application/json' })`
 *   for a signed webhook, say), where it would split an allowed URL's own
 *   query into a second URL.
 *
 * **Not scanned:** a body no parser has read. `req.body` is then
 * `undefined`, and a handler that reads the request stream itself — or
 * a multipart parser such as multer that runs after this middleware —
 * sees values the guard never did. Mount this guard after the parsers.
 */
export function createExpressUrlGuard(
  policy: UrlPolicyOptions | UrlPolicy,
  options: ExpressGuardOptions = {},
): (req: MinimalExpressRequest, res: MinimalExpressResponse, next: MinimalExpressNext) => void {
  const scanBody = options.body ?? true;
  const scanQuery = options.query ?? true;
  const scanParams = options.params ?? false;
  const statusCode = options.statusCode ?? 400;
  const urlPolicy = policy instanceof UrlPolicy ? policy : new UrlPolicy(policy);

  return (req, res, next) => {
    const candidates: unknown[] = [];
    if (scanBody) {
      const body = req.body;
      const declared = req.headers?.['content-type'];
      const contentType = typeof declared === 'string' ? declared : undefined;
      if (typeof body === 'string') candidates.push(...bodyTextCandidates(body, contentType));
      else if (body instanceof Uint8Array) candidates.push(...bodyTextCandidates(decodeBodyBytes(body), contentType));
      else candidates.push(body);
    }
    if (scanQuery) candidates.push(req.query);
    if (scanParams) candidates.push(req.params);

    for (const candidate of candidates) {
      const violation = guardToolInput(candidate, urlPolicy);
      if (violation) {
        res.status(statusCode).json(JSON.parse(violation));
        return;
      }
    }

    next();
  };
}
