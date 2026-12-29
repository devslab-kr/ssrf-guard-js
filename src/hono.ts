import { bodyTextCandidates, decodeBodyBytes } from './body-scan.js';
import { UrlPolicy } from './policy.js';
import { guardToolInput } from './tool-input.js';
import type { UrlPolicyOptions } from './types.js';

/**
 * Hono middleware — the Workers-native counterpart to
 * `createExpressUrlGuard`. Scans a request for URLs that the policy
 * rejects and answers with a structured error instead of letting the
 * handler fetch them.
 *
 * Shipped as a separate entry point (`@devslab/ssrf-guard-js/hono`) so
 * nothing here lands in the root bundle, and typed structurally against
 * the shape of a Hono context rather than importing Hono — the package
 * stays dependency-free, and any framework with the same shape works.
 *
 * ```ts
 * import { Hono } from 'hono';
 * import { createHonoUrlGuard } from '@devslab/ssrf-guard-js/hono';
 *
 * const app = new Hono();
 * app.post('/crawl', createHonoUrlGuard({ suffixes: ['example.com'] }), async (c) => {
 *   // Every URL-valued string in the JSON body has passed the policy.
 *   // A body that really is multipart is the exception — see below.
 *   const { url } = await c.req.json();
 *   ...
 * });
 * ```
 */

export interface MinimalHonoRequest {
  query(): Record<string, string>;
  /** Every value of every query parameter. Used when present. */
  queries?(): Record<string, string[]>;
  param(): Record<string, string>;
  header(name: string): string | undefined;
  json(): Promise<unknown>;
  parseBody(options?: { all?: boolean }): Promise<unknown>;
  /** The body as text. Used when `raw` is absent or already consumed. */
  text?(): Promise<string>;
  /** The underlying `Request`. Used to read the body under a byte limit. */
  raw?: Request;
}

export interface MinimalHonoContext {
  req: MinimalHonoRequest;
  json(body: unknown, status?: number): Response;
}

export type MinimalHonoNext = () => Promise<void>;

export interface HonoGuardOptions {
  /** Scan the request body. Default `true`. See the scanning note below. */
  body?: boolean;
  /** Scan query parameters, every value of a repeated one. Default `true`. */
  query?: boolean;
  /** Scan path parameters. Default `false`. */
  params?: boolean;
  /** Status for a request blocked by the URL policy. Default `400`. */
  statusCode?: number;
  /**
   * Largest body, in bytes, the guard will buffer in order to scan it.
   * Default `1_048_576` (1 MiB). Must be a non-negative integer.
   */
  maxBodyBytes?: number;
  /**
   * What happens to a body larger than `maxBodyBytes`.
   *
   * - `'reject'` (default): answer `413` without calling the handler. A
   *   body the guard did not read is a body it cannot vouch for.
   * - `'pass'`: call the handler with the body unscanned. Only for routes
   *   whose handler does not take URLs from the body, such as uploads.
   */
  oversizedBody?: 'reject' | 'pass';
  /**
   * Answer `415` for a request whose `Content-Type` names
   * `multipart/form-data` anywhere — the one kind of body the guard may
   * leave unscanned — instead of passing it to the handler. Default
   * `false`, because the multipart exclusion is long-standing documented
   * behaviour; turn it on for routes that never expect an upload.
   */
  rejectUnscannableBodies?: boolean;
}

const DEFAULT_MAX_BODY_BYTES = 1_048_576;

type BodyRead =
  | { kind: 'none' }
  | { kind: 'text'; text: string }
  | { kind: 'values'; values: unknown[] }
  | { kind: 'too_large' }
  | { kind: 'multipart' };

/** Decides, from the first bytes of a body, whether it is multipart framing. */
interface MultipartSniff {
  bytesNeeded: number;
  matches(prefix: Uint8Array): boolean;
}

// Anywhere in the header, any case: `Request.formData()` takes the last
// type of a comma-joined value, other parsers the first.
function namesMultipart(contentType: string): boolean {
  return contentType.toLowerCase().includes('multipart/form-data');
}

const BOUNDARY_PARAM = /boundary\s*=\s*(?:"([^"]*)"|([^\s;,]*))/gi;
const CR = 0x0d;
const LF = 0x0a;
const DASH = 0x2d;

/**
 * The label is the client's claim; this checks it against the body. A
 * multipart body opens with its delimiter line, `--<boundary>` and a line
 * break (or `--` again when it has no parts). Nothing that starts that
 * way is JSON, so `c.req.json()` cannot read what is skipped on the
 * strength of it. A body that does not start that way is not multipart,
 * whatever it is labelled, and is scanned like any other.
 */
function multipartSniff(contentType: string): MultipartSniff | undefined {
  if (!namesMultipart(contentType)) return undefined;
  const delimiters: Uint8Array[] = [];
  for (const match of contentType.matchAll(BOUNDARY_PARAM)) {
    const boundary = match[1] ?? match[2] ?? '';
    // RFC 2046 caps a boundary at 70 characters.
    if (boundary !== '' && boundary.length <= 70) delimiters.push(new TextEncoder().encode(`--${boundary}`));
  }
  // No usable boundary: no parser can read the body as multipart either.
  if (delimiters.length === 0) return undefined;

  return {
    bytesNeeded: Math.max(...delimiters.map((delimiter) => delimiter.byteLength)) + 2,
    matches(prefix) {
      return delimiters.some((delimiter) => {
        if (prefix.byteLength < delimiter.byteLength + 1) return false;
        for (let i = 0; i < delimiter.byteLength; i += 1) {
          if (prefix[i] !== delimiter[i]) return false;
        }
        const next = prefix[delimiter.byteLength];
        const after = prefix[delimiter.byteLength + 1];
        return next === LF || (next === CR && after === LF) || (next === DASH && after === DASH);
      });
    },
  };
}

function mediaType(contentType: string | undefined): string {
  return contentType?.split(';')[0]?.trim().toLowerCase() ?? '';
}

function normalizeMaxBodyBytes(value: number | undefined): number {
  if (value === undefined) return DEFAULT_MAX_BODY_BYTES;
  // NaN would compare false against every size and switch the bound off.
  if (!Number.isInteger(value) || value < 0) {
    throw new TypeError(`maxBodyBytes must be a non-negative integer, received: ${String(value)}`);
  }
  return value;
}

function joinChunks(chunks: Uint8Array[], length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function readStreamBounded(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
  sniff: MultipartSniff | undefined,
): Promise<Uint8Array | 'too_large' | 'multipart'> {
  const reader = stream.getReader();
  // Not awaited: a clone's cancel settles only once the original is
  // cancelled or drained too, which is the handler's business.
  const stop = () => void reader.cancel().catch(() => {});
  const chunks: Uint8Array[] = [];
  let seen = 0;
  let undecided = sniff !== undefined;
  for (;;) {
    const { done, value } = await reader.read();
    if (!done) {
      chunks.push(value);
      seen += value.byteLength;
    }
    // Before the size check: an upload is expected to be over the bound,
    // and is recognised from its first line, not buffered.
    if (undecided && sniff && (done || seen >= sniff.bytesNeeded)) {
      undecided = false;
      if (sniff.matches(joinChunks(chunks, seen))) {
        stop();
        return 'multipart';
      }
    }
    if (done) break;
    if (!undecided && seen > maxBytes) {
      stop();
      return 'too_large';
    }
  }
  return seen > maxBytes ? 'too_large' : joinChunks(chunks, seen);
}

async function readBody(req: MinimalHonoRequest, contentType: string, maxBytes: number): Promise<BodyRead> {
  const sniff = multipartSniff(contentType);
  const declared = Number(req.header('content-length'));
  const declaredTooLarge = Number.isFinite(declared) && declared > maxBytes;
  // Under the multipart label the length cannot settle it: a real upload
  // passes at any size, anything else is held to the bound.
  if (declaredTooLarge && !sniff) return { kind: 'too_large' };

  const raw = req.raw;
  if (raw && !raw.bodyUsed) {
    if (!raw.body) return { kind: 'none' };
    let copy: ReadableStream<Uint8Array> | null = null;
    try {
      // A clone, so the handler still gets the original.
      copy = raw.clone().body as ReadableStream<Uint8Array> | null;
    } catch {
      // Locked by another reader; fall through to the framework's copy.
    }
    if (copy) {
      // A counted read, because Content-Length may be absent or understated.
      const bytes = await readStreamBounded(copy, maxBytes, sniff);
      return typeof bytes === 'string' ? { kind: bytes } : { kind: 'text', text: decodeBodyBytes(bytes) };
    }
  }

  if (typeof req.text === 'function') {
    // Already consumed by earlier middleware. Hono serves its cached copy,
    // so the bytes are in memory whatever this guard decides.
    const text = await req.text();
    if (sniff?.matches(new TextEncoder().encode(text.slice(0, sniff.bytesNeeded)))) return { kind: 'multipart' };
    return new TextEncoder().encode(text).byteLength > maxBytes
      ? { kind: 'too_large' }
      : { kind: 'text', text };
  }

  // A context with only the parsers, so there are no bytes to check a
  // multipart label against and it earns no exemption. The declared type
  // does not decide whether JSON is tried — only whether the form parser
  // applies.
  if (declaredTooLarge) return { kind: 'too_large' };
  if (mediaType(contentType) === 'application/x-www-form-urlencoded') {
    return { kind: 'values', values: [await req.parseBody({ all: true })] };
  }
  return { kind: 'values', values: [await req.json()] };
}

function unscannable(reason: 'body_too_large' | 'unsupported_media_type', message: string) {
  return { error: 'ssrf_unscannable_body', reason, message };
}

/**
 * What is scanned, stated plainly because a guard with a silent gap is
 * worse than one with a known one.
 *
 * **Scanned:** every body that is not actually multipart, whatever its
 * `Content-Type` says — including a missing one, and including
 * `multipart/form-data` on a body that is something else. The declared
 * type does not choose the parser, because it does not constrain the
 * handler: `c.req.json()` parses a `text/plain` body, or one labelled
 * multipart, without complaint. The body is read once as text and scanned
 * three ways: as JSON (the whole tree), as urlencoded pairs (every value
 * of a repeated key), and as a single string (a body that is just a URL).
 * The pair reading is skipped in one case, a JSON object or array whose
 * declared type is JSON, where it would split an allowed URL's own query
 * (`?next=1&redirect_uri=https%3A%2F%2F…`) into a second URL.
 *
 * **Not scanned:**
 *
 * - A multipart body: the `Content-Type` names `multipart/form-data`
 *   with a boundary **and** the body opens with that boundary's delimiter
 *   line (`--<boundary>` and a line break). Both are required; the label
 *   alone exempts nothing, and such a body is held to `maxBodyBytes` like
 *   any other. Parsing real multipart here would buffer uploaded files
 *   inside a guard that runs on every request. Route uploads past this
 *   middleware, validate their URL fields in the handler, or set
 *   `rejectUnscannableBodies` to refuse them. A handler that takes the
 *   text of a multipart body and parses it by hand as something else is
 *   reading values the guard did not.
 * - A body over `maxBodyBytes` when `oversizedBody` is `'pass'`.
 * - A JSON document declared as JSON that the handler parses by hand as
 *   form pairs (`new URLSearchParams(await c.req.text())`).
 * - Text that is not UTF-8. `c.req.json()` reads UTF-8 only, so a handler
 *   would have to decode such a body by hand to use it.
 * - Request headers.
 *
 * The body is read from a clone of the request, so the handler's own
 * `c.req.json()` / `parseBody()` / `text()` still resolve.
 */
export function createHonoUrlGuard(
  policy: UrlPolicyOptions | UrlPolicy,
  options: HonoGuardOptions = {},
): (c: MinimalHonoContext, next: MinimalHonoNext) => Promise<Response | void> {
  const scanBody = options.body ?? true;
  const scanQuery = options.query ?? true;
  const scanParams = options.params ?? false;
  const statusCode = options.statusCode ?? 400;
  const maxBodyBytes = normalizeMaxBodyBytes(options.maxBodyBytes);
  const rejectOversized = (options.oversizedBody ?? 'reject') === 'reject';
  const rejectUnscannable = options.rejectUnscannableBodies ?? false;
  // Built once rather than per request: a UrlPolicy normalizes its host
  // lists and scheme/port sets in the constructor.
  const urlPolicy = policy instanceof UrlPolicy ? policy : new UrlPolicy(policy);

  return async (c, next) => {
    const candidates: unknown[] = [];
    // `query()` returns one value per name; `?url=ok&url=evil` needs them all.
    if (scanQuery) candidates.push(c.req.queries ? c.req.queries() : c.req.query());
    if (scanParams) candidates.push(c.req.param());

    if (scanBody) {
      const contentType = c.req.header('content-type') ?? '';
      if (rejectUnscannable && namesMultipart(contentType)) {
        return c.json(
          unscannable('unsupported_media_type', 'multipart/form-data bodies are not scanned and this route refuses them'),
          415,
        );
      }
      let body: BodyRead = { kind: 'none' };
      try {
        body = await readBody(c.req, contentType, maxBodyBytes);
      } catch {
        // A body that cannot be read or parsed cannot be read by the
        // handler either. Leave it to the handler, which owns the
        // contract and will reject it with a message that fits the route.
      }
      if (body.kind === 'too_large' && rejectOversized) {
        return c.json(
          unscannable('body_too_large', `Request body exceeds maxBodyBytes (${maxBodyBytes}) and was not scanned`),
          413,
        );
      }
      if (body.kind === 'text') candidates.push(...bodyTextCandidates(body.text, contentType));
      if (body.kind === 'values') candidates.push(...body.values);
    }

    for (const candidate of candidates) {
      const violation = guardToolInput(candidate, urlPolicy);
      if (violation) return c.json(JSON.parse(violation), statusCode);
    }

    await next();
  };
}
