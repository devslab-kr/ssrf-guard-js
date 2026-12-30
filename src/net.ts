import ipaddr from 'ipaddr.js';

const NAT64_WELL_KNOWN = ipaddr.IPv6.parseCIDR('64:ff9b::/96');
const NAT64_LOCAL_USE = ipaddr.IPv6.parseCIDR('64:ff9b:1::/48');
const TEREDO = ipaddr.IPv6.parseCIDR('2001::/32');
const IPV4_COMPATIBLE = ipaddr.IPv6.parseCIDR('::/96');
const IPV4_TRANSLATED = ipaddr.IPv6.parseCIDR('::ffff:0:0:0/96');

// A host no real name normalizes to, so a hostname setter that silently
// refused its input is distinguishable from one that accepted it.
const IDNA_SENTINEL = 'idna-probe.ssrf-guard.invalid';

/**
 * Domain-to-ASCII (UTS #46, as the URL Standard applies it to hosts)
 * without `node:url`. Every target runtime runs this conversion inside the
 * WHATWG `URL` hostname setter, so asking the setter keeps this module —
 * and with it the root entry — free of Node built-ins on Workers, Deno,
 * Bun and browsers. Returns `''` when the host is rejected, the same
 * contract as `url.domainToASCII`.
 */
function domainToAscii(host: string): string {
  let url: URL;
  try {
    url = new URL(`ws://${IDNA_SENTINEL}`);
    // An invalid host leaves the previous hostname in place.
    url.hostname = host;
  } catch {
    return '';
  }
  const result = url.hostname;
  return result === IDNA_SENTINEL && host.toLowerCase() !== IDNA_SENTINEL ? '' : result;
}

export function normalizeHost(host: string | null | undefined): string | null {
  if (host == null) return null;
  let value = host.trim();
  if (value.length === 0) return value;

  if (value.startsWith('[') && value.endsWith(']') && value.length > 2) {
    value = value.slice(1, -1);
  }

  if (value.endsWith('.') && value.length > 1) {
    value = value.slice(0, -1);
  }

  if (looksLikeIpLiteral(value)) {
    return value.toLowerCase();
  }

  const ascii = domainToAscii(value);
  return (ascii || value).toLowerCase();
}

export function hostMatches(
  host: string | null | undefined,
  exactHosts: Iterable<string>,
  suffixes: Iterable<string>,
): boolean {
  const normalized = normalizeHost(host);
  if (!normalized) return false;

  for (const exact of exactHosts) {
    if (normalized === normalizeHost(exact)) return true;
  }

  for (const suffix of suffixes) {
    const normalizedSuffix = normalizeHost(suffix);
    if (!normalizedSuffix) continue;
    if (normalized === normalizedSuffix || normalized.endsWith(`.${normalizedSuffix}`)) {
      return true;
    }
  }

  return false;
}

export function looksLikeIpLiteral(host: string | null | undefined): boolean {
  if (!host) return false;
  const value = host.trim();
  if (value.startsWith('[') && value.endsWith(']')) return true;
  if (value.includes(':')) return true;
  if (/^\d+$/.test(value)) return true;
  if (/^0[xX][0-9a-fA-F.]+$/.test(value)) return true;
  if (/^0[0-9.]+$/.test(value)) return true;
  return /^\d{1,3}(\.\d{1,3}){1,3}$/.test(value);
}

/**
 * Whether an IP address is private, local, or otherwise not a public
 * unicast destination. Accepts the spellings an address arrives in:
 * bare, bracketed (`[::1]`), and with an IPv6 zone (`fe80::1%eth0`,
 * or `%25eth0` as it appears inside a URL).
 *
 * Returns `false` for input that is not an IP address at all — a
 * hostname says nothing about where it resolves. Pair with
 * `looksLikeIpLiteral` when the input may be either.
 */
export function isPrivateOrLocalIp(input: string): boolean {
  const parsed = parseIp(input);
  if (!parsed) return false;
  return isPrivateParsedIp(parsed);
}

/**
 * The DNS-answer form of the check: an address that cannot be parsed is
 * blocked rather than waved through, because a resolver answer the guard
 * cannot classify is not one it can vouch for.
 */
export function isBlockedResolvedAddress(address: string): boolean {
  const parsed = parseIp(address);
  return !parsed || isPrivateParsedIp(parsed);
}

function parseIp(input: string): ipaddr.IPv4 | ipaddr.IPv6 | null {
  if (typeof input !== 'string') return null;
  let value = input.trim();
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
  // The zone names an interface, not an address; classification ignores it.
  const zone = value.indexOf('%');
  if (zone !== -1 && value.includes(':')) value = value.slice(0, zone);
  try {
    return ipaddr.parse(value);
  } catch {
    return null;
  }
}

function isPrivateParsedIp(parsed: ipaddr.IPv4 | ipaddr.IPv6): boolean {

  if (parsed.kind() === 'ipv4') {
    return isPrivateIpv4(parsed.toByteArray());
  }

  const ipv6 = parsed as ipaddr.IPv6;
  if (ipv6.isIPv4MappedAddress()) {
    return isPrivateIpv4(ipv6.toIPv4Address().toByteArray());
  }

  const bytes = ipv6.toByteArray();
  if (bytes[0] === 0x20 && bytes[1] === 0x02) {
    return isPrivateIpv4(bytes.slice(2, 6));
  }

  // RFC 8215 §5 reserves local translation space without fixing an IPv4
  // layout. Even RFC 6052's /48 layout splits the address around byte 8.
  if (ipv6.match(NAT64_LOCAL_USE)) return true;

  // Both /96 formats carry IPv4 in the final 32 bits. This also keeps
  // :: and ::1 blocked, since both tails fall within IPv4 0.0.0.0/8.
  // RFC 2765 IPv4-translated (`::ffff:0:a.b.c.d`) shares that layout.
  if (ipv6.match(NAT64_WELL_KNOWN) || ipv6.match(IPV4_COMPATIBLE) || ipv6.match(IPV4_TRANSLATED)) {
    return isPrivateIpv4(bytes.slice(12));
  }

  if (ipv6.match(TEREDO)) {
    // RFC 4380 §4: the server is in cleartext, the client is bitwise inverted.
    const server = bytes.slice(4, 8);
    const client = bytes.slice(12).map((byte) => byte ^ 0xff);
    return isPrivateIpv4(server) || isPrivateIpv4(client);
  }

  if ((bytes[0]! & 0xfe) === 0xfc) return true;
  if (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0x80) return true;
  // `fec0::/10` site-local. Deprecated by RFC 3879 and therefore easy to
  // leave out, but still routed on networks that predate the deprecation
  // — which is exactly where an internal address lives. The JVM sibling
  // catches it through `isSiteLocalAddress()`.
  if (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0xc0) return true;
  if (bytes[0] === 0xff) return true;

  return false;
}

function isPrivateIpv4(bytes: readonly number[]): boolean {
  if (bytes.length !== 4) return false;
  const ip = (((bytes[0]! << 24) >>> 0) | (bytes[1]! << 16) | (bytes[2]! << 8) | bytes[3]!) >>> 0;
  if (inRange(ip, 0x00000000, 8)) return true;
  if (inRange(ip, 0x0a000000, 8)) return true;
  if (inRange(ip, 0x64400000, 10)) return true;
  if (inRange(ip, 0x7f000000, 8)) return true;
  if (inRange(ip, 0xa9fe0000, 16)) return true;
  if (inRange(ip, 0xac100000, 12)) return true;
  // 192.0.0.0/24 IETF protocol assignments (RFC 6890): DS-Lite, NAT64
  // discovery, PCP anycast — infrastructure addresses, never a public site.
  if (inRange(ip, 0xc0000000, 24)) return true;
  if (inRange(ip, 0xc0a80000, 16)) return true;
  if (inRange(ip, 0xc6120000, 15)) return true;
  if (inRange(ip, 0xe0000000, 4)) return true;
  // 240.0.0.0/4 reserved (RFC 1112), which also covers limited broadcast.
  // Unroutable on the internet, but some private networks do carry it.
  return inRange(ip, 0xf0000000, 4);
}

function inRange(ip: number, base: number, prefixLength: number): boolean {
  const mask = prefixLength === 0 ? 0 : (0xffffffff << (32 - prefixLength)) >>> 0;
  return (ip & mask) === (base & mask);
}
