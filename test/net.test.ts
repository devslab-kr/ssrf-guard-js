import { describe, expect, it } from 'vitest';
import {
  hostMatches,
  isPrivateOrLocalIp,
  looksLikeIpLiteral,
  normalizeHost,
} from '../src/index.js';

describe('hostMatches', () => {
  it('matches exact hosts case-insensitively', () => {
    expect(hostMatches('API.partner.com', ['api.partner.com'], [])).toBe(true);
    expect(hostMatches('api.partner.com', ['API.partner.com'], [])).toBe(true);
  });

  it('normalizes IDN hosts on both sides', () => {
    expect(hostMatches('café.example.com', ['xn--caf-dma.example.com'], [])).toBe(true);
    expect(hostMatches('CAFÉ.example.com', ['café.example.com'], [])).toBe(true);
  });

  it('matches suffixes only on label boundaries', () => {
    expect(hostMatches('api.partner.example.com', [], ['example.com'])).toBe(true);
    expect(hostMatches('example.com', [], ['example.com'])).toBe(true);
    expect(hostMatches('badexample.com', [], ['example.com'])).toBe(false);
    expect(hostMatches('example.com.evil.tld', [], ['example.com'])).toBe(false);
  });

  it('strips trailing dots', () => {
    expect(hostMatches('example.com.', ['example.com'], [])).toBe(true);
    expect(hostMatches('api.partner.example.com.', [], ['example.com'])).toBe(true);
  });
});

describe('isPrivateOrLocalIp', () => {
  it.each([
    '127.0.0.1',
    '127.255.255.254',
    '10.0.0.1',
    '10.255.255.255',
    '172.16.0.1',
    '172.31.255.255',
    '192.168.0.1',
    '192.168.255.255',
    '169.254.0.1',
    '169.254.169.254',
    '100.64.0.1',
    '100.127.255.255',
    '198.18.0.1',
    '198.19.255.255',
    '0.0.0.0',
    '255.255.255.255',
    '224.0.0.1',
  ])('blocks private/local IPv4 %s', (ip) => {
    expect(isPrivateOrLocalIp(ip)).toBe(true);
  });

  it.each(['8.8.8.8', '1.1.1.1', '13.107.6.152', '172.217.0.0', '192.0.2.1'])(
    'allows public IPv4 %s',
    (ip) => {
      expect(isPrivateOrLocalIp(ip)).toBe(false);
    },
  );

  it.each(['::1', 'fe80::1', 'fc00::1', 'fd00::1', 'ff00::1'])('blocks private/local IPv6 %s', (ip) => {
    expect(isPrivateOrLocalIp(ip)).toBe(true);
  });

  // Both found by the JVM-sibling parity audit: the Java side catches
  // these through InetAddress.isAnyLocalAddress() / isSiteLocalAddress(),
  // and this side classified them as public.
  it('blocks the unspecified address, like 0.0.0.0', () => {
    expect(isPrivateOrLocalIp('::')).toBe(true);
    expect(isPrivateOrLocalIp('0.0.0.0')).toBe(true);
  });

  it.each(['fec0::1', 'feff:ffff::1'])('blocks deprecated IPv6 site-local %s', (ip) => {
    expect(isPrivateOrLocalIp(ip)).toBe(true);
  });

  // fe80::/10 and fec0::/10 differ only in the two bits this masks, so a
  // wrong mask would swallow the whole fe00::/8 block. 2001:db8:: also
  // starts with 0x20, guarding the 6to4 branch next door.
  it('does not over-reach into neighbouring IPv6 space', () => {
    expect(isPrivateOrLocalIp('fe00::1')).toBe(false);
    expect(isPrivateOrLocalIp('fe40::1')).toBe(false);
    expect(isPrivateOrLocalIp('2001:db8::1')).toBe(false);
  });

  it('blocks IPv4-mapped IPv6 private addresses', () => {
    expect(isPrivateOrLocalIp('::ffff:127.0.0.1')).toBe(true);
    expect(isPrivateOrLocalIp('::ffff:10.0.0.5')).toBe(true);
    expect(isPrivateOrLocalIp('::ffff:169.254.169.254')).toBe(true);
  });

  it('blocks 6to4 addresses that wrap private IPv4', () => {
    expect(isPrivateOrLocalIp('2002:0a00:0001::')).toBe(true);
  });

  it.each([
    '64:ff9b::10.0.0.5',
    '0064:FF9B:0000:0000:0000:0000:7F00:0001',
    '64:ff9b::6440:0', // start of shared address space
    '64:ff9b::647f:ffff',
    '64:ff9b::',
    '64:ff9b::ffff:ffff',
    '::7f00:1',
    '0:0:0:0:0:0:AC1F:FFFF',
    '::192.168.0.1',
    '::ffff:a9fe:1',
    '2002:ac10:0::1',
  ])('applies the IPv4 block list to %s', (ip) => {
    expect(isPrivateOrLocalIp(ip)).toBe(true);
  });

  it.each([
    '64:ff9b:1::',
    '64:ff9b:1:c0a8:1:200::', // RFC 6052 /48, split 192.168.1.2 around the u octet
    '64:ff9b:1:1234:5678:9abc:808:808', // a more-specific /96 with a public tail
    '0064:FF9B:0001:FFFF:FFFF:FFFF:FFFF:FFFF',
  ])('blocks the entire local-use translation prefix including %s', (ip) => {
    expect(isPrivateOrLocalIp(ip)).toBe(true);
  });

  it.each([
    '2001:0:808:808:8000:abcd:f5ff:fffa', // client 10.0.0.5
    '2001:0000:0808:0808:0000:1234:80FF:FFFE', // client 127.0.0.1
    '2001:0:c0a8:1::fefe:fefe', // private server, public client
  ])('blocks Teredo when either endpoint is private in %s', (ip) => {
    expect(isPrivateOrLocalIp(ip)).toBe(true);
  });

  it.each([
    '64:ff9b::8.8.8.8',
    '64:ff9b::643f:ffff',
    '64:ff9b::6480:0',
    '64:ff9b:0:0:0:1:7f00:1', // outside the well-known /96
    '64:ff9b:0:ffff:ffff:ffff:ffff:ffff', // immediately below local-use /48
    '64:ff9b:2::', // immediately above local-use /48
    '2001:0:808:808:8000:1234:fefe:fefe', // public Teredo server and client
    '2001:0:808:808:8000:1234:7ffe:fffe', // decoded client 128.1.0.1
    '2001:1::',
    '::808:808',
    '::1:7f00:1', // outside compatible /96
    '::ffff:8.8.8.8',
    '2002:808:808::1',
    '2606:4700:4700::7f00:1',
  ])('keeps public endpoints and unrelated IPv6 space allowed for %s', (ip) => {
    expect(isPrivateOrLocalIp(ip)).toBe(false);
  });

  it('allows public IPv6', () => {
    expect(isPrivateOrLocalIp('2606:4700:4700::1111')).toBe(false);
  });
});

describe('looksLikeIpLiteral', () => {
  it.each([
    '127.0.0.1',
    '0.0.0.0',
    '2130706433',
    '0x7f000001',
    '0x7f.0.0.1',
    '0177.0.0.1',
    '127.1',
    '::1',
    '[::1]',
    '[::ffff:127.0.0.1]',
    'fe80::1',
  ])('detects %s as an IP literal', (host) => {
    expect(looksLikeIpLiteral(host)).toBe(true);
  });

  it.each(['example.com', 'api.partner.example.com', 'xn--caf-dma.example.com', 'localhost', 'host-with-dashes.com'])(
    'does not treat %s as an IP literal',
    (host) => {
      expect(looksLikeIpLiteral(host)).toBe(false);
    },
  );
});

describe('normalizeHost', () => {
  it.each([
    ['example.com', 'example.com'],
    ['EXAMPLE.com', 'example.com'],
    ['example.com.', 'example.com'],
    ['[::1]', '::1'],
    ['[2001:db8::1]', '2001:db8::1'],
    ['  example.com  ', 'example.com'],
    ['café.example.com', 'xn--caf-dma.example.com'],
  ])('normalizes %s', (input, expected) => {
    expect(normalizeHost(input)).toBe(expected);
  });
});

describe('isPrivateOrLocalIp — reserved and special-purpose ranges', () => {
  it.each(['240.0.0.1', '250.1.2.3', '255.255.255.254', '192.0.0.1', '192.0.0.170', '192.0.0.255'])(
    'blocks reserved IPv4 %s',
    (ip) => {
      expect(isPrivateOrLocalIp(ip)).toBe(true);
    },
  );

  it.each(['192.0.1.1', '192.1.0.1', '191.255.255.255', '223.255.255.255'])(
    'keeps neighbouring public IPv4 %s allowed',
    (ip) => {
      expect(isPrivateOrLocalIp(ip)).toBe(false);
    },
  );

  it.each([
    '::ffff:0:10.0.0.5',
    '::ffff:0:127.0.0.1',
    '::ffff:0:a9fe:a9fe',
    '0:0:0:0:ffff:0:c0a8:1',
    '::ffff:240.0.0.1',
    '64:ff9b::f000:1',
    '2002:c000:0001::',
  ])('applies the IPv4 block list to %s', (ip) => {
    expect(isPrivateOrLocalIp(ip)).toBe(true);
  });

  it('keeps a public IPv4-translated address allowed', () => {
    expect(isPrivateOrLocalIp('::ffff:0:8.8.8.8')).toBe(false);
  });

  it.each(['[::1]', '[fe80::1]', '[::ffff:10.0.0.5]', ' [fc00::1] ', 'fe80::1%eth0', '[fe80::1%25eth0]', '[fe80::1%eth0]'])(
    'accepts bracketed or zone-suffixed input %s',
    (ip) => {
      expect(isPrivateOrLocalIp(ip)).toBe(true);
    },
  );

  it('keeps bracketed public addresses allowed and non-addresses false', () => {
    expect(isPrivateOrLocalIp('[2606:4700:4700::1111]')).toBe(false);
    expect(isPrivateOrLocalIp('2606:4700:4700::1111%eth0')).toBe(false);
    expect(isPrivateOrLocalIp('example.com')).toBe(false);
    expect(isPrivateOrLocalIp('')).toBe(false);
  });
});
