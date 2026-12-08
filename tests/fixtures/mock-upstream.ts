export function createMockUpstreamFetch() {
  const stats = {
    totalCalls: 0,
    httpCalls: 0,
    dohCloudflareCalls: 0,
    dohGoogleCalls: 0,
    urlsFetched: [] as string[],
  };

  const dnsTxt: Record<string, string[]> = {
    'github.com': ['"v=spf1 ip4:192.30.252.0/22 include:_spf.github.com ~all"'],
    '_spf.github.com': ['"v=spf1 ip4:140.82.112.0/20 ~all"'],
    '_dmarc.github.com': ['"v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@github.com"'],
    '_mta-sts.github.com': ['"v=STSv1; id=20261208T000000Z"'],
    'default._bimi.github.com': ['"v=BIMI1; l=https://github.com/logo.svg; a=https://github.com/cert.pem"'],
    's1._domainkey.github.com': ['"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"'],
    'weak.example': ['"v=spf1 +all"'],
    '_dmarc.weak.example': [],
    '_mta-sts.weak.example': [],
    'default._bimi.weak.example': [],
    'cycle.example': ['"v=spf1 include:loop.example -all"'],
    'loop.example': ['"v=spf1 include:cycle.example -all"'],
    '_dmarc.cycle.example': ['"v=DMARC1; p=none"'],
    '_mta-sts.cycle.example': [],
    'default._bimi.cycle.example': [],
    'fallback.example': ['"v=spf1 -all"'],
    '_dmarc.fallback.example': ['"v=DMARC1; p=reject; rua=mailto:dmarc@fallback.example"'],
    '_mta-sts.fallback.example': [],
    'default._bimi.fallback.example': [],
  };

  const dnsMx: Record<string, string[]> = {
    'github.com': ['1 aspmx.l.google.com.', '5 alt1.aspmx.l.google.com.'],
    'weak.example': [],
    'cycle.example': ['10 mail.cycle.example.'],
    'fallback.example': ['0 .'],
  };

  function dohJson(answers: Array<{ type: number; data: string }>) {
    return new Response(JSON.stringify({ Status: 0, Answer: answers }), {
      status: 200,
      headers: { 'content-type': 'application/dns-json' },
    });
  }

  const fetchImpl = async (input: string | URL | Request): Promise<Response> => {
    const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    stats.totalCalls += 1;
    stats.urlsFetched.push(urlStr);
    const parsed = new URL(urlStr);

    if (parsed.hostname === 'cloudflare-dns.com' || parsed.hostname === 'dns.google') {
      const qname = (parsed.searchParams.get('name') ?? '').toLowerCase();
      const qtype = (parsed.searchParams.get('type') ?? 'TXT').toUpperCase();
      if (parsed.hostname === 'cloudflare-dns.com') {
        stats.dohCloudflareCalls += 1;
        if (qname.endsWith('fallback.example')) {
          return new Response('Service Unavailable', { status: 503 });
        }
      } else {
        stats.dohGoogleCalls += 1;
      }
      if (qtype === 'MX') {
        const records = dnsMx[qname] ?? [];
        return dohJson(records.map((data) => ({ type: 15, data })));
      }
      const records = dnsTxt[qname] ?? [];
      return dohJson(records.map((data) => ({ type: 16, data })));
    }

    stats.httpCalls += 1;

    if (urlStr === 'https://example.com' || urlStr === 'https://example.com/') {
      return new Response(
        '<!doctype html><html><head><title>Example Domain</title><link rel="canonical" href="https://example.com/"></head><body><h1>Example</h1></body></html>',
        {
          status: 200,
          headers: {
            'content-type': 'text/html; charset=utf-8',
            'strict-transport-security': 'max-age=31536000',
            'content-security-policy': "default-src 'self'",
            'x-content-type-options': 'nosniff',
          },
        },
      );
    }

    if (urlStr === 'https://github.com' || urlStr === 'https://github.com/') {
      return new Response(
        '<!doctype html><html><head><title>GitHub</title><link rel="canonical" href="https://github.com/"></head><body>GitHub</body></html>',
        {
          status: 200,
          headers: {
            'content-type': 'text/html; charset=utf-8',
            'strict-transport-security': 'max-age=31536000; includeSubDomains',
            'content-security-policy': "default-src 'none'",
            'x-content-type-options': 'nosniff',
          },
        },
      );
    }

    if (urlStr === 'https://mta-sts.github.com/.well-known/mta-sts.txt') {
      return new Response('version: STSv1\nmode: enforce\nmx: *.aspmx.l.google.com\nmax_age: 604800\n', {
        status: 200,
        headers: { 'content-type': 'text/plain' },
      });
    }

    if (urlStr === 'https://old.example.org/post') {
      return new Response(null, {
        status: 301,
        headers: { location: 'https://new.example.org/post' },
      });
    }

    if (urlStr === 'https://new.example.org/post') {
      return new Response(
        '<html><head><title>Migrated Post</title><link rel="canonical" href="https://new.example.org/post"></head><body>Moved</body></html>',
        {
          status: 200,
          headers: { 'content-type': 'text/html; charset=utf-8' },
        },
      );
    }

    if (urlStr === 'https://dead.example.org/missing') {
      return new Response('Not Found', { status: 404, headers: { 'content-type': 'text/plain' } });
    }

    if (urlStr === 'https://downgrade.example.org/start') {
      return new Response(null, {
        status: 302,
        headers: { location: 'http://downgrade.example.org/plain' },
      });
    }

    if (urlStr === 'http://downgrade.example.org/plain') {
      return new Response('<html><head><title>Plain HTTP</title></head><body>Insecure</body></html>', {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });
    }

    if (urlStr === 'https://ssrf-redirect.example.org/jump') {
      return new Response(null, {
        status: 302,
        headers: { location: 'http://169.254.169.254/latest/meta-data/' },
      });
    }

    return new Response('Not Mocked', { status: 404 });
  };

  return { fetchImpl, stats };
}
