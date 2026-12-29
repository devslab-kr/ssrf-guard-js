import { SsrfGuardError } from './error.js';
import { looksLikeIpLiteral, normalizeHost } from './net.js';
import { defaultPortForScheme, UrlPolicy, validateUrl } from './policy.js';
import { followRedirectsGuarded, type FetchImpl } from './redirect.js';
import { normalizeMaxBytes } from './response-cap.js';
import type { UrlPolicyOptions } from './types.js';

/**
 * URL-time guarded fetch for runtimes that cannot run `safeFetch`'s
 * DNS checks — Cloudflare Workers, browsers, edge runtimes. Validates
 * the URL and EVERY redirect hop against the policy before following,
 * with the same header-stripping and method-downgrade semantics as
 * `safeFetch`, but performs no DNS resolution and no IP pinning.
 *
 * That gap is real: a hostname that resolves to a private address
 * passes URL-time checks. The policy allowlist (`exactHosts` /
 * `suffixes`) is therefore the primary control here — `guardedFetch`
 * inherits the package's fail-closed default (empty allowlist allows
 * nothing). To open a specific host, put it in the allowlist; for
 * "crawl the customer's own site" flows, derive the allowlist from the
 * submitted URL with `sameSitePolicy`. For genuinely arbitrary URL
 * fetching, use `safeFetch` in a Node egress service instead.
 */

export interface GuardedFetchOptions extends RequestInit {
  maxRedirects?: number;
  /** Override the fetch implementation (tests, instrumented clients). */
  fetchImpl?: FetchImpl;
  /**
   * Called with the final validated URL — the last hop's URL after all
   * redirects were followed. More reliable than `Response.url`, which
   * a custom `fetchImpl` (test fakes, instrumented clients) may leave
   * empty. Not called when the fetch throws.
   */
  onFinalUrl?: (url: URL) => void;
  /**
   * Maximum response body size in bytes. An oversized body is rejected
   * with a `blocked_response_size` `SsrfGuardError` — on the declared
   * `Content-Length` before anything is read, or mid-stream at read
   * time when the length is absent or understated. Never truncated
   * silently. Must be a non-negative integer.
   */
  maxBytes?: number;
}

export async function guardedFetch(
  input: string | URL,
  policy: UrlPolicyOptions | UrlPolicy,
  init: GuardedFetchOptions = {},
): Promise<Response> {
  const urlPolicy = policy instanceof UrlPolicy ? policy : new UrlPolicy(policy);
  const url = validateUrl(input, urlPolicy);
  const { maxRedirects = 5, fetchImpl, onFinalUrl, maxBytes, ...requestInit } = init;
  const cap = normalizeMaxBytes(maxBytes);

  return followRedirectsGuarded({
    url,
    policy: urlPolicy,
    init: requestInit,
    maxRedirects,
    fetchImpl: fetchImpl ?? ((u, i) => fetch(u, i)),
    ...(onFinalUrl ? { onFinalUrl } : {}),
    ...(cap === undefined ? {} : { maxBytes: cap }),
  });
}

// Names that only resolve inside a network. A "site the user submitted"
// under one of these is an internal host by construction.
const NON_PUBLIC_SUFFIXES = [
  'localhost',
  'local',
  'internal',
  'intranet',
  'lan',
  'home',
  'corp',
  'private',
  'localdomain',
  'home.arpa',
];

// Second-level labels that registries hand out registrations under
// (`co.uk`, `com.au`, `gov.uk`), so `<label>.<cc>` is a public suffix
// rather than somebody's site.
const SECOND_LEVEL_REGISTRY_LABELS = new Set([
  'com', 'net', 'org', 'gov', 'edu', 'mil', 'int', 'nom', 'gob', 'gouv', 'govt',
  'ltd', 'plc', 'sch', 'nhs', 'info', 'biz', 'name', 'pro', 'idv', 'gen', 'web', 'firm',
]);

/**
 * Whether a two-label host looks like a public suffix: a two-letter
 * country TLD under a registry label or a label of at most two letters
 * (`co`, `ac`, `or`, `ne`, `go`). No public-suffix list ships with the
 * package (JS-007), so this is a shape test, and it errs toward "yes":
 * a short private domain such as `db.de` is treated as a suffix and
 * only loses its other subdomains, where the opposite mistake would
 * allow every site under `co.uk`.
 */
function looksLikePublicSuffix(host: string): boolean {
  const labels = host.split('.');
  if (labels.length !== 2) return false;
  const [second, tld] = labels as [string, string];
  if (!/^[a-z]{2}$/.test(tld)) return false;
  return second.length <= 2 || SECOND_LEVEL_REGISTRY_LABELS.has(second);
}

function isNonPublicName(host: string): boolean {
  if (!host.includes('.')) return true;
  return NON_PUBLIC_SUFFIXES.some((suffix) => host === suffix || host.endsWith(`.${suffix}`));
}

/**
 * Policy for "fetch pages from the site the user just submitted":
 * locks the whole fetch — redirects included — to the submitted URL's
 * domain. A leading `www.` is stripped so apex ↔ www redirects
 * survive; subdomains of the registered host stay reachable.
 *
 * Two things it will not do, because either would turn "this site" into
 * "this network" or "this TLD":
 *
 * - **Non-public hosts are refused** with an `SsrfGuardError`: IP
 *   literals (`blocked_ip_literal`), and `localhost`, single-label names
 *   and `.internal` / `.local` / `.lan`-style names (`blocked_host`).
 *   Allowlist an internal host explicitly instead.
 * - **A public suffix never becomes the suffix.** `https://www.com/`
 *   keeps `www.com`, and where stripping `www.` would leave a
 *   registry-style name such as `co.uk`, the policy falls back to exact
 *   hosts — the submitted host and its apex/`www.` peer — with no
 *   subdomains. The check is a shape heuristic, not a public-suffix list;
 *   a multi-tenant suffix it does not recognise (`github.io`) is still
 *   treated as one site when submitted bare.
 *
 * `overrides` merges on top, so callers can still open extra hosts
 * (`exactHosts`/`suffixes` are additive) or tighten schemes/ports:
 *
 * ```ts
 * await guardedFetch(input, sameSitePolicy(input, { allowedSchemes: ['https'] }));
 * ```
 */
export function sameSitePolicy(
  input: string | URL,
  overrides: UrlPolicyOptions = {},
): UrlPolicyOptions {
  let host: string | null;
  try {
    host = normalizeHost((input instanceof URL ? input : new URL(input)).hostname);
  } catch (error) {
    throw new SsrfGuardError('blocked_other', `Invalid URL: ${String(input)}`, {
      url: String(input),
      cause: error,
    });
  }
  if (!host) {
    throw new SsrfGuardError('blocked_host', 'URL is missing a host', {
      url: String(input),
    });
  }
  if (looksLikeIpLiteral(host)) {
    throw new SsrfGuardError('blocked_ip_literal', `An IP address is not a site: ${host}`, {
      host,
      url: String(input),
    });
  }
  if (isNonPublicName(host)) {
    throw new SsrfGuardError('blocked_host', `Not a public site: ${host}`, {
      host,
      url: String(input),
    });
  }

  // Strip `www.` only when a domain is left: `www.com` is itself the site.
  const labels = host.split('.');
  const site = labels[0] === 'www' && labels.length > 2 ? labels.slice(1).join('.') : host;
  if (looksLikePublicSuffix(site)) {
    const peer = site === host ? `www.${host}` : site;
    return {
      ...overrides,
      exactHosts: [...(overrides.exactHosts ?? []), host, peer],
    };
  }
  return {
    ...overrides,
    suffixes: [...(overrides.suffixes ?? []), site],
  };
}

/**
 * Policy for "talk to exactly this endpoint and nowhere else": locks the
 * fetch — redirects included — to the given URL's **origin**, meaning its
 * scheme, host, and port together. No `www.` peer, no subdomains.
 *
 * The sibling of `sameSitePolicy`, for the other intent. Use this one for
 * a registered API base, a webhook target, a configured upstream —
 * anywhere the exact endpoint is known and anything else is a mistake.
 * Use `sameSitePolicy` when the input is a site a user submitted and the
 * whole domain is fair game.
 *
 * Locking the port matters and is easy to get wrong by hand: a base of
 * `https://api.example.com:8443/v1` needs `8443` allowed, which the
 * package's default `allowedPorts` does not include. A hand-written
 * `{ exactHosts: [u.hostname] }` therefore rejects its own base URL —
 * quietly, and only for the non-standard-port deployments.
 *
 * ```ts
 * await guardedFetch(target, singleHostPolicy(registeredApiBase));
 * ```
 *
 * `overrides` merges on top. Note that `exactHosts` and `suffixes` are
 * additive, so passing them widens the lock rather than replacing it.
 */
export function singleHostPolicy(
  input: string | URL,
  overrides: UrlPolicyOptions = {},
): UrlPolicyOptions {
  let url: URL;
  try {
    url = input instanceof URL ? input : new URL(input);
  } catch (error) {
    throw new SsrfGuardError('blocked_other', `Invalid URL: ${String(input)}`, {
      url: String(input),
      cause: error,
    });
  }

  const host = normalizeHost(url.hostname);
  if (!host) {
    throw new SsrfGuardError('blocked_host', 'URL is missing a host', {
      url: String(input),
    });
  }

  const scheme = url.protocol.replace(/:$/, '').toLowerCase();
  const port = url.port === '' ? defaultPortForScheme(scheme) : Number(url.port);

  return {
    ...overrides,
    exactHosts: [...(overrides.exactHosts ?? []), host],
    allowedSchemes: overrides.allowedSchemes ?? [scheme],
    allowedPorts: overrides.allowedPorts ?? [port],
  };
}
