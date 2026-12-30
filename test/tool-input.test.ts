import { describe, expect, it } from 'vitest';
import {
  createGuardedToolHandler,
  guardToolInput,
  guardToolInputJson,
  SsrfGuardError,
  UrlPolicy,
} from '../src/index.js';

const policy = { exactHosts: ['api.example.com'] };

describe('guardToolInputJson', () => {
  it('returns null for blank or non-JSON input', () => {
    expect(guardToolInputJson(null, policy)).toBeNull();
    expect(guardToolInputJson('', policy)).toBeNull();
    expect(guardToolInputJson('   ', policy)).toBeNull();
    expect(guardToolInputJson('not json at all', policy)).toBeNull();
  });

  it('allows input without URLs', () => {
    expect(guardToolInputJson('{"query":"weather today","limit":5}', policy)).toBeNull();
  });

  it('allows whitelisted top-level URLs', () => {
    expect(guardToolInputJson('{"url":"https://api.example.com/v1"}', policy)).toBeNull();
  });

  it('blocks metadata URLs with a structured error payload', () => {
    const error = guardToolInputJson('{"url":"http://169.254.169.254/latest/meta-data/"}', policy);
    expect(error).toContain('"error":"ssrf_blocked"');
    expect(error).toContain('"reason":"blocked_ip_literal"');
    expect(error).toContain('"url":"http://169.254.169.254/latest/meta-data/"');
    expect(error).toContain('"guidance":');
  });

  it('blocks nested URL fields', () => {
    const error = guardToolInputJson('{"request":{"target":"https://evil.com/"},"timeout":5}', policy);
    expect(error).toContain('"error":"ssrf_blocked"');
  });

  it('blocks URLs inside arrays', () => {
    const error = guardToolInputJson('{"urls":["https://api.example.com/ok","https://evil.com/bad"]}', policy);
    expect(error).toContain('"error":"ssrf_blocked"');
  });

  it('blocks obfuscated IP literals', () => {
    const error = guardToolInputJson('{"url":"http://2130706433/"}', policy);
    expect(error).toContain('"reason":"blocked_ip_literal"');
  });

  it('throws when configured to throw on violations', () => {
    expect(() => guardToolInputJson('{"url":"http://10.0.0.5/"}', policy, { throwOnViolation: true })).toThrow(
      SsrfGuardError,
    );
  });

  it('ignores schemes without an authority', () => {
    expect(guardToolInputJson('{"to":"mailto:user@example.com"}', policy)).toBeNull();
    expect(guardToolInputJson('{"id":"urn:uuid:abc"}', policy)).toBeNull();
  });

  it('blocks non-http scheme URLs with an authority', () => {
    const ftp = guardToolInput({ url: 'ftp://internal.host/file' }, policy);
    expect(ftp).toContain('"reason":"blocked_scheme"');

    const file = guardToolInput({ url: 'file:///etc/passwd' }, policy);
    expect(file).toContain('"reason":"blocked_scheme"');

    const gopher = guardToolInput({ url: 'gopher://10.0.0.5:70/x' }, policy);
    expect(gopher).toContain('"reason":"blocked_scheme"');
  });

  it('blocks protocol-relative URLs against the host policy', () => {
    const blocked = guardToolInput({ url: '//169.254.169.254/latest/meta-data/' }, policy);
    expect(blocked).toContain('"reason":"blocked_ip_literal"');

    const localhost = guardToolInput({ url: '//localhost:3000/admin' }, policy);
    expect(localhost).toContain('"error":"ssrf_blocked"');

    expect(guardToolInput({ url: '//api.example.com/v1' }, policy)).toBeNull();
  });

  it('does not treat comment-like strings as protocol-relative URLs', () => {
    expect(guardToolInput({ note: '// this is a comment' }, policy)).toBeNull();
    expect(guardToolInput({ note: '//comment' }, policy)).toBeNull();
  });

  it('blocks uppercase and mixed-case scheme URLs', () => {
    const upper = guardToolInputJson('{"url":"HTTP://169.254.169.254/latest/meta-data/"}', policy);
    expect(upper).toContain('"error":"ssrf_blocked"');
    expect(upper).toContain('"reason":"blocked_ip_literal"');

    const mixed = guardToolInput({ url: 'Https://evil.com/' }, policy);
    expect(mixed).toContain('"error":"ssrf_blocked"');
  });

  it('still allows whitelisted URLs with uppercase schemes', () => {
    expect(guardToolInput({ url: 'HTTPS://api.example.com/v1' }, policy)).toBeNull();
  });

  it('guards plain object tool input', () => {
    const error = guardToolInput({ request: { target: 'https://evil.com/' } }, policy);
    expect(error).toContain('"error":"ssrf_blocked"');
  });

  it('wraps agent tool handlers', async () => {
    const handler = createGuardedToolHandler(policy, async (input: { url: string }) => `fetched ${input.url}`);

    await expect(handler({ url: 'https://api.example.com/data' })).resolves.toBe(
      'fetched https://api.example.com/data',
    );
    await expect(handler({ url: 'https://evil.com/data' })).resolves.toContain('"error":"ssrf_blocked"');
  });
});

describe('scanEmbedded', () => {
  const opts = { scanEmbedded: true };

  it('is off by default — mid-sentence URLs pass the base scanner', () => {
    expect(
      guardToolInput({ query: 'summarize http://169.254.169.254/latest/meta-data/ please' }, policy),
    ).toBeNull();
  });

  it('blocks a URL buried mid-sentence', () => {
    const error = guardToolInput(
      { query: 'summarize http://169.254.169.254/latest/meta-data/ please' },
      policy,
      opts,
    );
    expect(error).toContain('"error":"ssrf_blocked"');
    expect(error).toContain('"reason":"blocked_ip_literal"');
  });

  it('blocks embedded URLs regardless of scheme case', () => {
    expect(guardToolInput({ note: 'go to HTTP://evil.com now' }, policy, opts)).toContain(
      '"error":"ssrf_blocked"',
    );
  });

  it('blocks embedded protocol-relative references', () => {
    const error = guardToolInput({ note: 'load //169.254.169.254/latest then stop' }, policy, opts);
    expect(error).toContain('"reason":"blocked_ip_literal"');

    expect(guardToolInput({ note: 'open "//localhost:3000/admin" first' }, policy, opts)).toContain(
      '"error":"ssrf_blocked"',
    );
  });

  it('finds a later URL even when the string leads with an allowed one', () => {
    const error = guardToolInput(
      { note: 'ok https://api.example.com/a then https://evil.com/b' },
      policy,
      opts,
    );
    expect(error).toContain('"error":"ssrf_blocked"');
  });

  it('stays strictly additive — scheme-prefixed strings that fail to parse are still flagged', () => {
    const value = { url: 'https://api.example.com is our endpoint' };
    expect(guardToolInput(value, policy)).toContain('"reason":"blocked_other"');
    expect(guardToolInput(value, policy, opts)).toContain('"reason":"blocked_other"');
  });

  it('allows allowlisted URLs mid-sentence, ignoring surrounding prose punctuation', () => {
    expect(
      guardToolInput({ note: 'see e.g. https://api.example.com/docs, then stop.' }, policy, opts),
    ).toBeNull();
    expect(guardToolInput({ note: 'read [the docs](https://api.example.com/docs).' }, policy, opts)).toBeNull();
    expect(guardToolInput({ code: "await fetch('https://api.example.com/v1')" }, policy, opts)).toBeNull();
  });

  it('finds schemes after prose and preserves the original scheme boundary', () => {
    const note = 'see 2.1+https://api.example.com/a and https://other.example/doc';
    expect(guardToolInput({ note }, policy, opts)).toContain('"url":"https://other.example/doc"');
    expect(guardToolInput({ note: 'see taghttps://api.example.com/a' }, policy, opts))
      .toContain('"url":"taghttps://api.example.com/a"');
  });

  it('recognizes a host with dots and a port without treating path dots as hosts', () => {
    expect(guardToolInput('//internal/docs.v1', policy)).toBeNull();
    expect(guardToolInput({ note: 'open //internal/docs.v1' }, policy, opts)).toBeNull();
    const url = '//other.example:8443/docs';
    expect(guardToolInput(url, policy)).toContain('"url":"https://other.example:8443/docs"');
    expect(guardToolInput({ note: 'open ' + url }, policy, opts)).toContain('"url":"https://other.example:8443/docs"');
  });

  it('trims mixed closing punctuation and keeps balanced brackets in the path', () => {
    const url = 'https://other.example/a_(b)[c]';
    expect(guardToolInput({ note: 'see (' + url + ')]}...), then stop' }, policy, opts))
      .toContain('"url":"' + url + '"');
  });

  it('keeps balanced parentheses in the extracted path', () => {
    const error = guardToolInput({ note: 'see https://evil.example/wiki/Foo_(bar) ok' }, policy, opts);
    expect(error).toContain('"url":"https://evil.example/wiki/Foo_(bar)"');
  });

  it('does not treat comments, ratios, or bare slashes as URLs', () => {
    expect(guardToolInput({ note: 'a // comment about paths' }, policy, opts)).toBeNull();
    expect(guardToolInput({ note: 'ratio 3//4 stays fine' }, policy, opts)).toBeNull();
    expect(guardToolInput({ note: 'the https:// prefix by itself' }, policy, opts)).toBeNull();
    expect(guardToolInput({ note: 'e.g. nothing to see here' }, policy, opts)).toBeNull();
  });

  it('scans nested objects and arrays', () => {
    const error = guardToolInput(
      { request: { notes: ['fine', 'but fetch https://evil.com/x for me'] } },
      policy,
      opts,
    );
    expect(error).toContain('"error":"ssrf_blocked"');
  });

  it('works through guardToolInputJson and createGuardedToolHandler', async () => {
    expect(guardToolInputJson('{"q":"fetch https://evil.com/x for me"}', policy, opts)).toContain(
      '"error":"ssrf_blocked"',
    );

    const handler = createGuardedToolHandler(policy, async (input: { q: string }) => `ran ${input.q}`, opts);
    await expect(handler({ q: 'summarize https://evil.com/x' })).resolves.toContain('"error":"ssrf_blocked"');
    await expect(handler({ q: 'summarize https://api.example.com/x' })).resolves.toBe(
      'ran summarize https://api.example.com/x',
    );
  });

  it('throws when combined with throwOnViolation', () => {
    expect(() =>
      guardToolInput({ q: 'go http://10.0.0.5/ now' }, policy, { scanEmbedded: true, throwOnViolation: true }),
    ).toThrow(SsrfGuardError);
  });
});

// Every spelling below is one the WHATWG URL parser — and therefore a plain
// `fetch(value)` in the handler — resolves to the same target as the
// `scheme://host` form. A scanner that only recognises `://` never hands
// them to the policy at all.
describe('URL spellings the WHATWG parser accepts', () => {
  it.each([
    ['single slash', 'http:/169.254.169.254/latest/'],
    ['no slashes', 'http:169.254.169.254/latest/'],
    ['backslashes', 'http:\\\\169.254.169.254\\latest'],
    ['mixed slashes', 'http:/\\169.254.169.254/'],
    ['no slashes, host name', 'https:evil.example'],
    ['uppercase scheme, no slashes', 'HTTP:169.254.169.254'],
    ['tab inside the scheme', 'ht\ttp://169.254.169.254/'],
    ['newline before the colon', 'http\n://169.254.169.254/'],
    ['carriage return inside the host', 'http://169.254.\r169.254/'],
    ['leading C0 control', '\u0001http://169.254.169.254/'],
    ['leading NUL and trailing control', '\u0000http:169.254.169.254/\u001f'],
    ['ws without slashes', 'ws:169.254.169.254/socket'],
    ['wss with one slash', 'wss:/evil.example/socket'],
    ['ftp without slashes', 'ftp:internal.host/file'],
    ['file with one slash', 'file:/etc/passwd'],
    ['file with backslashes', 'file:\\\\fileserver\\share'],
  ])('blocks %s', (_name, url) => {
    expect(guardToolInputJson(JSON.stringify({ url }), policy)).toContain('"error":"ssrf_blocked"');
    expect(guardToolInput({ nested: [{ url }] }, policy)).toContain('"error":"ssrf_blocked"');
  });

  it('blocks a special-scheme value that still does not parse', () => {
    expect(guardToolInput({ url: 'https:%' }, policy)).toContain('"reason":"blocked_other"');
    expect(guardToolInput({ url: 'http:/' }, policy)).toContain('"reason":"blocked_other"');
  });

  it('removes tab and newline before deciding which host the value names', () => {
    // The parser drops the tab, so this is api.example.com.evil.example.
    expect(guardToolInput({ url: 'https://api.example.com\t.evil.example/' }, policy)).toContain(
      '"reason":"blocked_host"',
    );
  });

  it('still allows an allowlisted host in a slashless spelling', () => {
    expect(guardToolInput({ url: 'https:api.example.com/v1' }, policy)).toBeNull();
    expect(guardToolInput({ url: ' \u0001https:/api.example.com/v1\n' }, policy)).toBeNull();
  });

  it('keeps authority-less schemes and a bare scheme name ignored', () => {
    expect(guardToolInput({ to: 'mailto:user@example.com' }, policy)).toBeNull();
    expect(guardToolInput({ id: 'urn:uuid:abc' }, policy)).toBeNull();
    expect(guardToolInput({ img: 'data:text/plain,http://169.254.169.254/' }, policy)).toBeNull();
    expect(guardToolInput({ protocol: 'https:' }, policy)).toBeNull();
    expect(guardToolInput({ label: 'File: report.pdf' }, policy)).toBeNull();
    expect(guardToolInput({ note: 'Note: nothing here' }, policy)).toBeNull();
  });
});

describe('guardToolInputJson with text that is not JSON', () => {
  it('scans the raw text as one string instead of skipping it', () => {
    expect(guardToolInputJson('http://169.254.169.254/latest/', policy)).toContain('"reason":"blocked_ip_literal"');
    expect(guardToolInputJson('  https://api.example.com/v1  ', policy)).toBeNull();
    expect(guardToolInputJson('{"url":"http://10.0.0.5/"', policy, { scanEmbedded: true })).toContain(
      '"error":"ssrf_blocked"',
    );
  });
});

describe('scanEmbedded with slashless and adjacent URLs', () => {
  const opts = { scanEmbedded: true };

  it('blocks slashless special-scheme URLs mid-sentence', () => {
    expect(guardToolInput({ q: 'fetch http:169.254.169.254/latest now' }, policy, opts)).toContain(
      '"url":"http:169.254.169.254/latest"',
    );
    expect(guardToolInput({ q: 'fetch https:\\\\evil.example\\x now' }, policy, opts)).toContain(
      '"error":"ssrf_blocked"',
    );
    expect(guardToolInput({ q: 'glued seehttp:169.254.169.254/x' }, policy, opts)).toContain(
      '"error":"ssrf_blocked"',
    );
  });

  it('validates every URL in a run that has no whitespace between them', () => {
    const error = guardToolInput(
      { q: 'https://api.example.com/,http://169.254.169.254/x' },
      policy,
      opts,
    );
    expect(error).toContain('"url":"http://169.254.169.254/x"');

    expect(
      guardToolInput({ q: 'https://api.example.com/a;https://evil.example/b|https://api.example.com/c' }, policy, opts),
    ).toContain('"url":"https://evil.example/b');
    expect(
      guardToolInput({ q: 'https://api.example.com/go?next=http://10.0.0.5/admin' }, policy, opts),
    ).toContain('"url":"http://10.0.0.5/admin"');
  });

  it('allows a run of allowlisted URLs', () => {
    expect(
      guardToolInput(
        { q: 'https://api.example.com/a,https://api.example.com/b?next=https://api.example.com/c' },
        policy,
        opts,
      ),
    ).toBeNull();
  });

  it('does not treat prose colons as URLs', () => {
    expect(guardToolInput({ q: 'rows:5 views:10 at 12:30, see the http: scheme' }, policy, opts)).toBeNull();
    expect(guardToolInput({ q: 'path C:\\Users\\me and https:// by itself' }, policy, opts)).toBeNull();
  });

  it('fails closed instead of doing quadratic work on a run of nested schemes', () => {
    const started = Date.now();
    const slashless = guardToolInput({ q: 'http:'.repeat(100_000) + 'x' }, policy, opts);
    const slashed = guardToolInput({ q: 'a://'.repeat(100_000) + 'x' }, policy, opts);
    expect(slashless).toContain('"error":"ssrf_blocked"');
    expect(slashed).toContain('"error":"ssrf_blocked"');
    expect(Date.now() - started).toBeLessThan(5_000);
  });
});

describe('traversal of hostile structures', () => {
  function nest(depth: number, leaf: unknown): unknown {
    let value = leaf;
    for (let i = 0; i < depth; i += 1) value = i % 2 === 0 ? [value] : { next: value };
    return value;
  }

  it('returns a guard result for deeply nested input instead of overflowing the stack', () => {
    expect(guardToolInput(nest(200_000, 'https://api.example.com/ok'), policy)).toBeNull();
    expect(guardToolInput(nest(200_000, 'http://169.254.169.254/'), policy)).toContain(
      '"reason":"blocked_ip_literal"',
    );
  });

  it('handles deeply nested JSON text', () => {
    const depth = 50_000;
    const json = '['.repeat(depth) + '"http://169.254.169.254/"' + ']'.repeat(depth);
    expect(guardToolInputJson(json, policy)).toContain('"error":"ssrf_blocked"');
  });

  it('terminates on cyclic structures and still scans them', () => {
    const cyclic: Record<string, unknown> = { name: 'loop' };
    cyclic.self = cyclic;
    cyclic.list = [cyclic, { again: cyclic }];
    expect(guardToolInput(cyclic, policy)).toBeNull();

    cyclic.url = 'http://10.0.0.5/';
    expect(guardToolInput(cyclic, policy)).toContain('"error":"ssrf_blocked"');
  });

  it('scans URL instances', () => {
    expect(guardToolInput({ target: new URL('http://169.254.169.254/latest/') }, policy)).toContain(
      '"reason":"blocked_ip_literal"',
    );
    expect(guardToolInput(new URL('https://evil.example/'), policy)).toContain('"reason":"blocked_host"');
    expect(guardToolInput({ target: new URL('https://api.example.com/v1') }, policy)).toBeNull();
  });

  it('scans Map keys and values and Set members', () => {
    expect(guardToolInput(new Map([['target', 'http://10.0.0.5/']]), policy)).toContain('"error":"ssrf_blocked"');
    expect(guardToolInput(new Map([['http://10.0.0.5/', 1]]), policy)).toContain('"error":"ssrf_blocked"');
    expect(guardToolInput({ urls: new Set(['https://api.example.com/', 'https://evil.example/']) }, policy)).toContain(
      '"error":"ssrf_blocked"',
    );
    expect(guardToolInput(new Map([['a', new Set([new Map([['b', 'https://api.example.com/']])])]]), policy)).toBeNull();
  });

  it('reports the first violation in document order', () => {
    const error = guardToolInput(
      { a: ['https://first.example/'], b: { c: 'https://second.example/' } },
      policy,
    );
    expect(error).toContain('"url":"https://first.example/"');
  });

  it('does not walk binary payloads element by element', () => {
    expect(guardToolInput({ file: new Uint8Array(1_000_000), url: 'https://api.example.com/' }, policy)).toBeNull();
  });
});

// "HTTP: The Definitive Guide" starts with a special scheme and a colon,
// and names no host: the parser rejects a space in the host. It is prose
// only while that holds, which the last test checks against the parser.
describe('a special scheme name followed by a space', () => {
  it.each([
    'HTTP: The Definitive Guide',
    'FTP: how it works',
    'https: the secure one',
    'WS: sockets, in brief',
    'http: see /docs or mail a@b.example',
  ])('treats %j as prose', (value) => {
    expect(guardToolInput({ title: value }, policy)).toBeNull();
    expect(guardToolInputJson(JSON.stringify({ title: value }), policy)).toBeNull();
    expect(guardToolInput({ title: value }, policy, { scanEmbedded: true })).toBeNull();
    expect(() => new URL(value)).toThrow();
  });

  it.each([
    ['userinfo carries the space', 'http: x@169.254.169.254/'],
    ['empty-looking userinfo', 'http: @169.254.169.254'],
    ['no space at all', 'http:169.254.169.254'],
    ['tab, which the parser deletes', 'http:\t169.254.169.254'],
    ['newline, which the parser deletes', 'http:\n169.254.169.254/'],
    ['zero-width space, which IDNA drops', 'http:\u200b169.254.169.254'],
    ['byte-order mark, which IDNA drops', 'http:\ufeff169.254.169.254'],
    ['no-break space before userinfo', 'http:\u00a0x@169.254.169.254'],
    ['slashless host name', 'https:evil.example'],
  ])('still blocks %s', (_name, value) => {
    expect(guardToolInput({ url: value }, policy)).toContain('"error":"ssrf_blocked"');
  });

  it('never ignores a value the URL parser would accept', () => {
    const pieces = [' ', '\u00a0', '\u3000', '\u200b', '\ufeff', 'a', 'B', '1', '.', '@', ':', '/', '\\', '?', '#', '%20', '[', ']', '-'];
    const parses = (value: string) => {
      try {
        new URL(value);
        return true;
      } catch {
        return false;
      }
    };
    const shared = new UrlPolicy(policy);
    let ignored = 0;
    const visit = (tail: string, depth: number) => {
      for (const scheme of ['http', 'WSS', 'ftp']) {
        const value = `${scheme}:${tail}`;
        if (guardToolInput(value, shared) === null && value.trim() !== `${scheme}:`) {
          ignored += 1;
          expect(parses(value), JSON.stringify(value)).toBe(false);
        }
      }
      if (depth === 0) return;
      for (const piece of pieces) visit(tail + piece, depth - 1);
    };
    for (const first of [' ', '\u00a0', '\u3000', 'a']) visit(first, 3);
    // The exemption is exercised, not vacuous.
    expect(ignored).toBeGreaterThan(1000);
    // About 80,000 inputs: 3 s on an idle machine, over the 5 s default on a busy one.
  }, 30_000);
});
