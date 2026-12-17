import test from 'node:test';
import assert from 'node:assert/strict';
import worker, {
  APP_REGISTRY,
  getKeepWarmConfig,
  isAllowedOrigin,
  resolveRoute,
  sanitizeRedirectLocation,
} from '../src/index.js';

function createMockCache() {
  const store = new Map();
  return {
    store,
    async match(req) {
      const key = typeof req === 'string' ? req : req.url;
      const hit = store.get(key);
      return hit ? hit.clone() : undefined;
    },
    async put(req, res) {
      const key = typeof req === 'string' ? req : req.url;
      store.set(key, res.clone());
    },
  };
}

function createCtx() {
  const pending = [];
  return {
    pending,
    waitUntil(p) {
      pending.push(Promise.resolve(p));
    },
    async flush() {
      await Promise.all(pending);
    },
  };
}

test('1. Prefix routing resolves all 35+ apps, strips unsafe headers, blocks open redirects & passes WebSockets', async () => {
  assert.ok(APP_REGISTRY.length >= 33, `Expected >= 33 apps, got ${APP_REGISTRY.length}`);

  for (const app of APP_REGISTRY) {
    const resolved = resolveRoute(`${app.prefix}/api/v1/ping`, {});
    assert.ok(resolved, `Missing route for ${app.prefix}`);
    assert.equal(resolved.origin, app.origin);
    assert.equal(resolved.upstreamPath, '/api/v1/ping');
    assert.equal(resolved.stripPrefix, app.prefix);
  }

  // Verify header stripping, relative Location rewrite & external open-redirect blocking
  let capturedReq = null;
  const env = {
    __FETCH: async req => {
      capturedReq = req;
      const mode = new URL(req.url).searchParams.get('mode');
      if (mode === 'rel-redirect') {
        return new Response(null, { status: 302, headers: { Location: '/login?next=1' } });
      }
      if (mode === 'open-redirect') {
        return new Response(null, { status: 302, headers: { Location: 'https://evil.example.com/phish' } });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  };

  const req = new Request('https://edge.vinacore.pages.dev/wms/api/v1/stock?mode=ok', {
    method: 'GET',
    headers: {
      'CF-Connecting-IP': '1.2.3.4',
      Connection: 'keep-alive',
      'X-Custom': 'yes',
    },
  });
  const res = await worker.fetch(req, env, createCtx());
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('X-Upstream-Service'), 'https://miniwms-iegk.onrender.com');
  assert.equal(capturedReq.headers.get('cf-connecting-ip'), null);
  assert.equal(capturedReq.headers.get('connection'), null);
  assert.equal(capturedReq.headers.get('X-Forwarded-Prefix'), '/wms');
  assert.equal(capturedReq.headers.get('X-Custom'), 'yes');

  // Relative redirect rewritten under /wms
  const relRes = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/wms/auth?mode=rel-redirect'),
    env,
    createCtx()
  );
  assert.equal(relRes.headers.get('Location'), '/wms/login?next=1');

  // External redirect stripped to prevent open redirect
  const evilRes = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/wms/auth?mode=open-redirect'),
    env,
    createCtx()
  );
  assert.equal(evilRes.headers.get('Location'), null);

  // WebSocket pass-through for SignalR /cskh/hubs/chat
  let wsTarget = null;
  let wsUpgradeHeader = null;
  const wsEnv = {
    __FETCH: async req => {
      wsTarget = req.url;
      wsUpgradeHeader = req.headers.get('Upgrade');
      return new Response('ws-passthrough-ok', { status: 200 });
    },
  };
  const wsRes = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/cskh/hubs/chat', {
      headers: { Upgrade: 'websocket', Connection: 'Upgrade' },
    }),
    wsEnv,
    createCtx()
  );
  assert.equal(wsRes.status, 200);
  assert.equal(wsTarget, 'https://minicskh-2afa.onrender.com/hubs/chat');
  assert.equal(wsUpgradeHeader, 'websocket');
});

test('2. scheduled() Cron pings all 4 keep-warm targets cleanly, handles partial failures & warns on account collision', async () => {
  const pingedUrls = [];
  const env = {
    KEEP_WARM_KEYS: 'booking,sso,macro,contract',
    __FETCH: async url => {
      pingedUrls.push(String(url));
      if (String(url).includes('minicontract')) {
        throw new Error('ECONNRESET');
      }
      if (String(url).includes('minibooking')) {
        return new Response('booting', { status: 503 });
      }
      return new Response('ok', { status: 200 });
    },
  };

  const summary = await worker.scheduled({ cron: '*/10 * * * *' }, env, createCtx());
  assert.equal(pingedUrls.length, 4);
  assert.ok(pingedUrls.includes('https://minibooking-v2.onrender.com/healthz'));
  assert.ok(pingedUrls.includes('https://minisso-pw2f.onrender.com/healthz'));
  assert.ok(pingedUrls.includes('https://macroflowatlas.onrender.com/api/v1/health'));
  assert.ok(pingedUrls.includes('https://minicontract-512u.onrender.com/healthz'));
  assert.equal(summary.quotaSafe, true);
  assert.equal(summary.hotApps.length, 4);
  assert.equal(summary.hotApps.find(x => x.key === 'sso')?.ok, true);
  assert.equal(summary.hotApps.find(x => x.key === 'contract')?.ok, false);

  // Quota collision warning when >1 app on same Render account
  const warnCfg = getKeepWarmConfig({ KEEP_WARM_KEYS: 'dms,mobile,sso,macro' });
  assert.equal(warnCfg.quotaSafe, false);
  assert.ok(warnCfg.warnings.some(w => w.includes('acc-5')));
});

test('3. Edge cache caches safe public GETs and SKIPS requests with Authorization or Cookie', async () => {
  const mockCache = createMockCache();
  let upstreamCalls = 0;
  const env = {
    __CACHE: mockCache,
    __FETCH: async () => {
      upstreamCalls++;
      return new Response(JSON.stringify({ items: [1, 2, 3], call: upstreamCalls }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  };

  // Public GET -> MISS then HIT with Cache-Control public, max-age=120, stale-while-revalidate=600
  const ctx1 = createCtx();
  const r1 = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/api/v1/mst-dealer'),
    env,
    ctx1
  );
  await ctx1.flush();
  assert.equal(r1.headers.get('X-Edge-Cache'), 'MISS');
  assert.equal(r1.headers.get('Cache-Control'), 'public, max-age=120, stale-while-revalidate=600');
  assert.equal(upstreamCalls, 1);

  const r2 = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/api/v1/mst-dealer'),
    env,
    createCtx()
  );
  assert.equal(r2.headers.get('X-Edge-Cache'), 'HIT');
  assert.equal(upstreamCalls, 1);

  // Authenticated with Authorization -> BYPASS (never cached, never reads public cache)
  const ctxAuth = createCtx();
  const rAuth = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/api/v1/mst-dealer', {
      headers: { Authorization: 'Bearer secret-jwt-token' },
    }),
    env,
    ctxAuth
  );
  await ctxAuth.flush();
  assert.equal(rAuth.headers.get('X-Edge-Cache'), 'BYPASS');
  assert.equal(upstreamCalls, 2);

  // Authenticated with Cookie -> BYPASS
  const ctxCookie = createCtx();
  const rCookie = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/api/v1/mst-dealer', {
      headers: { Cookie: 'session_id=abc123' },
    }),
    env,
    ctxCookie
  );
  await ctxCookie.flush();
  assert.equal(rCookie.headers.get('X-Edge-Cache'), 'BYPASS');
  assert.equal(upstreamCalls, 3);
});

test('4. GET /edge/status defaults to 0 keep-warm pings (disabled) & respects 30s edge cache', async () => {
  const mockCache = createMockCache();
  let probes = 0;
  const env = {
    __CACHE: mockCache,
    __FETCH: async () => {
      probes++;
      return new Response('{"status":"healthy"}', { status: 200 });
    },
  };

  const ctx = createCtx();
  const res1 = await worker.fetch(new Request('https://edge.vinacore.pages.dev/edge/status'), env, ctx);
  await ctx.flush();
  assert.equal(res1.status, 200);
  assert.equal(res1.headers.get('X-Edge-Cache'), 'MISS');
  assert.equal(res1.headers.get('Cache-Control'), 'public, max-age=30, s-maxage=30');

  const body = await res1.json();
  assert.equal(body.ok, true);
  assert.equal(body.quotaSafe, true);
  assert.equal(body.hotApps.length, 0);
  assert.equal(typeof body.latencyMs, 'number');
  assert.ok(Date.parse(body.utc) > 0);
  assert.equal(probes, 0);

  // Second request hits 30s edge cache
  const res2 = await worker.fetch(new Request('https://edge.vinacore.pages.dev/edge/status'), env, createCtx());
  assert.equal(res2.headers.get('X-Edge-Cache'), 'HIT');
  assert.equal(probes, 0);
});

test('5. Slow (>timeout) or 502 HTML navigation renders branded auto-wake splash with ZERO XSS', async () => {
  // Case A: Upstream returns 502 for non-kept-warm HTML navigation
  const env502 = {
    __FETCH: async () => new Response('Bad Gateway', { status: 502 }),
  };
  const xssPath = '/wms/%3Cscript%3Ealert(1)%3C/script%3E?q=%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E';
  const res502 = await worker.fetch(
    new Request(`https://edge.vinacore.pages.dev${xssPath}`, {
      headers: { Accept: 'text/html,application/xhtml+xml' },
    }),
    env502,
    createCtx()
  );
  assert.equal(res502.status, 503);
  const html502 = await res502.text();
  assert.ok(html502.includes('VinaCore Cloud'));
  assert.ok(html502.includes('<meta http-equiv="refresh" content="5" />'));
  assert.ok(html502.includes('/wms/healthz'));
  assert.ok(!html502.includes('<script>alert(1)</script>'));
  assert.ok(!html502.includes('<img src=x'));

  // Case B: Slow cold-start > timeout triggers branded auto-wake splash
  let slowTimer;
  const envSlow = {
    WAKE_SPLASH_TIMEOUT_MS: '25',
    __FETCH: () =>
      new Promise(resolve => {
        slowTimer = setTimeout(() => resolve(new Response('late', { status: 200 })), 200);
      }),
  };
  const resSlow = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/cskh/Portal', {
      headers: { Accept: 'text/html' },
    }),
    envSlow,
    createCtx()
  );
  clearTimeout(slowTimer);
  assert.equal(resSlow.status, 503);
  assert.equal(resSlow.headers.get('X-VinaCore-Splash'), 'wake-timeout');
  const htmlSlow = await resSlow.text();
  assert.ok(htmlSlow.includes('MiniCSKH'));
  assert.ok(htmlSlow.includes('/cskh/healthz'));
});

test('6. Security #3: Protocol-relative SSRF (/dms//evil.com & backslash paths) cannot reach arbitrary hosts', async () => {
  const fetchedUrls = [];
  const env = {
    __FETCH: async req => {
      fetchedUrls.push(req.url);
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  };

  // Standard fetch: /dms//evil.com/api must normalize to minidms-v2.onrender.com, never evil.com
  const res = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms//evil.com/api?x=1', {
      headers: { Authorization: 'Bearer secret', Cookie: 'sid=1' },
    }),
    env,
    createCtx()
  );
  assert.equal(res.status, 200);
  assert.equal(fetchedUrls.length, 1);
  assert.equal(new URL(fetchedUrls[0]).origin, 'https://minidms-v2.onrender.com');
  assert.equal(fetchedUrls[0], 'https://minidms-v2.onrender.com/evil.com/api?x=1');

  // WebSocket pass-through: /dms//evil.com/hubs/chat must also stay on minidms-v2.onrender.com
  const wsRes = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms//evil.com/hubs/chat', {
      headers: { Upgrade: 'websocket', Connection: 'Upgrade' },
    }),
    env,
    createCtx()
  );
  assert.equal(wsRes.status, 200);
  assert.equal(new URL(fetchedUrls[1]).origin, 'https://minidms-v2.onrender.com');

  // Backslash in leading authority position is flagged by resolveRoute
  const badResolved = resolveRoute('/dms/\\evil.com/api', {});
  assert.equal(badResolved.invalidPath, true);

  // Even with raw backslash or encoded %5C in Request URL, upstream origin MUST stay minidms-v2.onrender.com
  const resBs = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/\\evil.com/api?x=2'),
    env,
    createCtx()
  );
  assert.equal(resBs.status, 200);
  assert.equal(new URL(fetchedUrls[2]).origin, 'https://minidms-v2.onrender.com');

  const resEncBs = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/%5Cevil.com/api?x=3'),
    env,
    createCtx()
  );
  assert.equal(resEncBs.status, 200);
  assert.equal(new URL(fetchedUrls[3]).origin, 'https://minidms-v2.onrender.com');
});

test('7. Security #4: Backslash (/\\evil.com) and protocol-relative (//evil.com) redirects are blocked', async () => {
  // Direct unit checks on sanitizeRedirectLocation for both root (stripPrefix='') and prefixed routes
  const rootMatch = { origin: 'https://minisso-pw2f.onrender.com', stripPrefix: '' };
  const dmsMatch = { origin: 'https://minidms-v2.onrender.com', stripPrefix: '/dms' };

  assert.equal(sanitizeRedirectLocation('/\\evil.com', rootMatch, 'https://vinacore-portal.pages.dev'), null);
  assert.equal(sanitizeRedirectLocation('/\\evil.com', dmsMatch, 'https://vinacore-portal.pages.dev'), null);
  assert.equal(sanitizeRedirectLocation('//evil.com', rootMatch, 'https://vinacore-portal.pages.dev'), null);
  assert.equal(sanitizeRedirectLocation('/\t/evil.com', rootMatch, 'https://vinacore-portal.pages.dev'), null);
  assert.equal(sanitizeRedirectLocation('/customer?next=1', rootMatch, 'https://vinacore-portal.pages.dev'), '/customer?next=1');
  assert.equal(sanitizeRedirectLocation('/login?next=1', dmsMatch, 'https://vinacore-portal.pages.dev'), '/dms/login?next=1');

  // End-to-end proxy test stripping Location: /\evil.com
  const env = {
    __FETCH: async req => {
      const target = new URL(req.url).searchParams.get('loc');
      return new Response(null, { status: 302, headers: { Location: target } });
    },
  };

  const resBackslash = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/auth?loc=' + encodeURIComponent('/\\evil.com')),
    env,
    createCtx()
  );
  assert.equal(resBackslash.status, 302);
  assert.equal(resBackslash.headers.get('Location'), null);

  const resDoubleSlash = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/auth?loc=' + encodeURIComponent('//evil.com')),
    env,
    createCtx()
  );
  assert.equal(resDoubleSlash.status, 302);
  assert.equal(resDoubleSlash.headers.get('Location'), null);
});

test('8. Security #5: X-Api-Key bypasses cache, private/Set-Cookie never cached, CORS never leaked from cache or wildcarded', async () => {
  const mockCache = createMockCache();
  let upstreamCalls = 0;
  const env = {
    __CACHE: mockCache,
    ALLOWED_ORIGINS: 'https://app.vinacore.vn',
    __FETCH: async req => {
      upstreamCalls++;
      const u = new URL(req.url);
      if (u.pathname.includes('private')) {
        return new Response(JSON.stringify({ secret: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'private, max-age=60' },
        });
      }
      if (u.pathname.includes('no-store')) {
        return new Response(JSON.stringify({ secret: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
        });
      }
      if (u.pathname.includes('no-cache')) {
        return new Response(JSON.stringify({ secret: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-cache' },
        });
      }
      if (u.pathname.includes('set-cookie')) {
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Set-Cookie': 'sid=xyz; HttpOnly; Secure' },
        });
      }
      return new Response(JSON.stringify({ public: true, call: upstreamCalls }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  };

  // A. Upstream Cache-Control: private, no-store, no-cache, Set-Cookie -> NEVER cached
  for (const seg of ['private', 'no-store', 'no-cache', 'set-cookie']) {
    const ctx = createCtx();
    const res = await worker.fetch(
      new Request(`https://edge.vinacore.pages.dev/dms/api/v1/public/${seg}`),
      env,
      ctx
    );
    await ctx.flush();
    assert.equal(res.headers.get('X-Edge-Cache'), 'BYPASS');
    assert.equal(mockCache.store.size, 0, `Cache must remain empty for ${seg}`);
  }

  // B. Public GET from allowed origin caches body WITHOUT storing CORS headers
  const ctxPub = createCtx();
  const resPub = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/api/v1/mst-dealer', {
      headers: { Origin: 'https://vinacore-portal.pages.dev' },
    }),
    env,
    ctxPub
  );
  await ctxPub.flush();
  assert.equal(resPub.headers.get('X-Edge-Cache'), 'MISS');
  assert.equal(resPub.headers.get('Access-Control-Allow-Origin'), 'https://vinacore-portal.pages.dev');
  assert.equal(resPub.headers.get('Access-Control-Allow-Credentials'), 'true');
  assert.equal(mockCache.store.size, 1);

  const [cachedEntry] = Array.from(mockCache.store.values());
  assert.equal(cachedEntry.headers.get('Access-Control-Allow-Origin'), null);
  assert.equal(cachedEntry.headers.get('Access-Control-Allow-Credentials'), null);
  assert.equal(cachedEntry.headers.get('Vary'), null);

  // C. X-Api-Key must NEVER read from or write to cache
  const callsBeforeApiKey = upstreamCalls;
  const ctxKey = createCtx();
  const resKey = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/api/v1/mst-dealer', {
      headers: { 'X-Api-Key': 'tenant-secret-key' },
    }),
    env,
    ctxKey
  );
  await ctxKey.flush();
  assert.equal(resKey.headers.get('X-Edge-Cache'), 'BYPASS');
  assert.equal(upstreamCalls, callsBeforeApiKey + 1);
  assert.equal(mockCache.store.size, 1);

  // D. Untrusted PaaS origins must NOT receive CORS headers (neither on MISS nor cache HIT)
  for (const badOrigin of ['https://evil.pages.dev', 'https://evil.workers.dev', 'https://evil.onrender.com']) {
    assert.equal(isAllowedOrigin(badOrigin, env), false);
    const resEvilHit = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/mst-dealer', {
        headers: { Origin: badOrigin },
      }),
      env,
      createCtx()
    );
    assert.equal(resEvilHit.headers.get('X-Edge-Cache'), 'HIT');
    assert.equal(resEvilHit.headers.get('Access-Control-Allow-Origin'), null);
    assert.equal(resEvilHit.headers.get('Access-Control-Allow-Credentials'), null);
  }

  // E. Exact allowlisted origins (deployed origin, dev localhost, ALLOWED_ORIGINS) receive CORS headers
  assert.equal(isAllowedOrigin('https://vinacore-portal.pages.dev', env), true);
  assert.equal(isAllowedOrigin('https://minidms-v2.onrender.com', env), true);
  assert.equal(isAllowedOrigin('http://localhost:5173', env), true);
  assert.equal(isAllowedOrigin('https://app.vinacore.vn', env), true);
});

test('8. Cloudflare R2 Edge Media Storage: upload, cached GET with SVG CSP, DELETE, and graceful 503 fallback', async () => {
  // Graceful 503 when MEDIA_BUCKET is not bound yet
  const unconfigured = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/edge/media/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ dataUrl: 'data:image/png;base64,iVBORw0KGgo=' }),
    }),
    {},
    createCtx()
  );
  assert.equal(unconfigured.status, 503);

  // Mock R2 bucket
  const r2Store = new Map();
  const mockBucket = {
    async put(key, bytes, opts) {
      r2Store.set(key, { bytes: new Uint8Array(bytes), httpMetadata: opts?.httpMetadata || {}, httpEtag: '"etag1"' });
    },
    async get(key) {
      const hit = r2Store.get(key);
      if (!hit) return null;
      return {
        httpMetadata: hit.httpMetadata,
        httpEtag: hit.httpEtag,
        async arrayBuffer() { return hit.bytes.buffer.slice(0); },
      };
    },
    async delete(key) { r2Store.delete(key); },
  };
  const mockCache = createMockCache();
  const env = { MEDIA_BUCKET: mockBucket, __CACHE: mockCache };

  // Reject invalid mime type
  const badRes = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/edge/media/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://minisso-pw2f.onrender.com' },
      body: JSON.stringify({ ownerType: 'avatar', ownerId: 'u1', dataUrl: 'data:text/html;base64,PHNjcmlwdD48L3NjcmlwdD4=' }),
    }),
    env,
    createCtx()
  );
  assert.equal(badRes.status, 400);

  // Upload valid SVG
  const svgB64 = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"></svg>').toString('base64');
  const upRes = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/edge/media/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://minisso-pw2f.onrender.com' },
      body: JSON.stringify({ ownerType: 'avatar', ownerId: 'admin', fileName: 'ava.svg', dataUrl: `data:image/svg+xml;base64,${svgB64}` }),
    }),
    env,
    createCtx()
  );
  assert.equal(upRes.status, 200);
  const upJson = await upRes.json();
  assert.equal(upJson.storage, 'cloudflare-r2');
  assert.ok(upJson.url.startsWith('https://edge.vinacore.pages.dev/edge/media/avatar/'));

  // GET from R2 (MISS -> cached) with CSP sandbox for SVG
  const ctxGet = createCtx();
  const getRes1 = await worker.fetch(new Request(upJson.url), env, ctxGet);
  await ctxGet.flush();
  assert.equal(getRes1.status, 200);
  assert.equal(getRes1.headers.get('Content-Type'), 'image/svg+xml');
  assert.equal(getRes1.headers.get('X-Media-Storage'), 'cloudflare-r2');
  assert.ok((getRes1.headers.get('Content-Security-Policy') || '').includes('sandbox'));

  // Second GET hits Edge Cache
  const getRes2 = await worker.fetch(new Request(upJson.url), env, createCtx());
  assert.equal(getRes2.status, 200);
  assert.equal(getRes2.headers.get('X-Edge-Cache'), 'HIT');

  // DELETE removes from R2
  const delRes = await worker.fetch(
    new Request(upJson.url, { method: 'DELETE', headers: { Origin: 'https://minisso-pw2f.onrender.com' } }),
    env,
    createCtx()
  );
  assert.equal(delRes.status, 204);
  assert.equal(r2Store.size, 0);
});

test('9. Cloudflare Edge Email Relay (/edge/email/status & /edge/email/send -> Brevo v3 HTTPS)', async () => {
  // Status without key
  const stRes = await worker.fetch(new Request('https://edge.vinacore.pages.dev/edge/email/status'), {}, createCtx());
  assert.equal(stRes.status, 200);
  const stJson = await stRes.json();
  assert.equal(stJson.configured, false);

  // Reject unauthorized caller when token secret is configured
  const unauthRes = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/edge/email/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to: 'a@b.com', subject: 'Hi', textContent: 'Test' }),
    }),
    { EDGE_EMAIL_RELAY_TOKEN: 'relay-secret', BREVO_API_KEY: 'test-key' },
    createCtx()
  );
  assert.equal(unauthRes.status, 401);

  // Forward valid payload to Brevo v3
  let capturedUrl = '';
  let capturedBody = null;
  const okRes = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/edge/email/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-VinaCore-Email-Token': 'relay-secret' },
      body: JSON.stringify({ to: 'client@demo.vn', subject: 'Hop dong #01', htmlContent: '<p>Ky dien tu</p>' }),
    }),
    {
      EDGE_EMAIL_RELAY_TOKEN: 'relay-secret',
      BREVO_API_KEY: 'test-key',
      BREVO_SENDER_EMAIL: 'noreply@vinacore.vn',
      __FETCH: async (u, init) => {
        capturedUrl = String(u);
        capturedBody = JSON.parse(init.body);
        return new Response(JSON.stringify({ messageId: '<msg-edge-1@brevo>' }), { status: 201 });
      },
    },
    createCtx()
  );
  assert.equal(okRes.status, 200);
  const okJson = await okRes.json();
  assert.equal(okJson.ok, true);
  assert.equal(okJson.messageId, '<msg-edge-1@brevo>');
  assert.equal(capturedUrl, 'https://api.brevo.com/v3/smtp/email');
  assert.equal(capturedBody.to[0].email, 'client@demo.vn');
});

test('10. Cloudflare R2 Multipart Enterprise Files (PDF/Audio/Office), ?download=1 Content-Disposition & Executable Block', async () => {
  const r2Store = new Map();
  const mockBucket = {
    async put(key, bytes, opts) {
      r2Store.set(key, {
        bytes: new Uint8Array(bytes),
        httpMetadata: opts?.httpMetadata || {},
        customMetadata: opts?.customMetadata || {},
        httpEtag: '"etag-mp1"',
      });
    },
    async get(key) {
      const hit = r2Store.get(key);
      if (!hit) return null;
      return {
        httpMetadata: hit.httpMetadata,
        customMetadata: hit.customMetadata,
        httpEtag: hit.httpEtag,
        async arrayBuffer() { return hit.bytes.buffer.slice(0); },
      };
    },
    async delete(key) { r2Store.delete(key); },
  };
  const env = { MEDIA_BUCKET: mockBucket, __CACHE: createMockCache() };

  // Status check
  const stRes = await worker.fetch(new Request('https://edge.vinacore.pages.dev/edge/media/status'), env, createCtx());
  assert.equal(stRes.status, 200);
  const stJson = await stRes.json();
  assert.equal(stJson.configured, true);
  assert.equal(stJson.supportsMultipart, true);

  // Multipart PDF upload
  const fdPdf = new FormData();
  fdPdf.append('ownerType', 'minicskh');
  fdPdf.append('ownerId', 'et20260001');
  fdPdf.append('file', new Blob(['%PDF-1.4\n%test\n%%EOF'], { type: 'application/pdf' }), 'bien-ban-cskh.pdf');
  const upPdf = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/edge/media/upload', { method: 'POST', body: fdPdf }),
    env,
    createCtx()
  );
  assert.equal(upPdf.status, 200);
  const pdfJson = await upPdf.json();
  assert.equal(pdfJson.storage, 'cloudflare-r2');
  assert.equal(pdfJson.contentType, 'application/pdf');
  assert.ok(pdfJson.url.endsWith('.pdf'));
  assert.ok(pdfJson.downloadUrl.endsWith('?download=1'));

  // GET ?download=1 returns Content-Disposition attachment with original fileName
  const dlRes = await worker.fetch(new Request(pdfJson.downloadUrl), env, createCtx());
  assert.equal(dlRes.status, 200);
  assert.equal(dlRes.headers.get('Content-Type'), 'application/pdf');
  assert.ok((dlRes.headers.get('Content-Disposition') || '').includes('bien-ban-cskh.pdf'));

  // Block dangerous executable/HTML upload
  const fdBad = new FormData();
  fdBad.append('file', new Blob(['<script>alert(1)</script>'], { type: 'text/html' }), 'evil.html');
  const badRes = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/edge/media/upload', { method: 'POST', body: fdBad }),
    env,
    createCtx()
  );
  assert.equal(badRes.status, 400);
});

test('16. Edge SSO Broker: establish, silent 0-click check handoff, logout, and open-redirect block', async () => {
  const calls = [];
  const env = {
    __FETCH: async (url, init) => {
      const body = init?.body ? JSON.parse(init.body) : {};
      calls.push({ url: String(url), body });
      if (String(url).endsWith('/api/auth/handoff/exchange')) {
        return new Response(JSON.stringify({ ok: true, refreshToken: 'rt_edge_demo_123' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).endsWith('/api/auth/handoff/mint')) {
        if (body.refreshToken === 'rt_edge_demo_123') {
          return new Response(JSON.stringify({ ok: true, ticket: 'vcht_single_use_999', expiresIn: 60 }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response(JSON.stringify({ error: 'invalid' }), { status: 401 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  };

  // 1. Block evil open-redirect target
  const evilRes = await worker.fetch(
    new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/sso/check?target=https://evil.com&returnTo=/'),
    env,
    createCtx()
  );
  assert.equal(evilRes.status, 400);

  // 2. Establish sets vc_edge_rt cookie and redirects to allowed VinaCore app
  const estRes = await worker.fetch(
    new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/sso/establish?ticket=vcht_init&returnTo=https%3A%2F%2Fminipay-yvvf.onrender.com%2F'),
    env,
    createCtx()
  );
  assert.equal(estRes.status, 302);
  assert.equal(estRes.headers.get('Location'), 'https://minipay-yvvf.onrender.com/');
  const setCookie = estRes.headers.get('Set-Cookie') || '';
  assert.ok(setCookie.includes('vc_edge_rt=rt_edge_demo_123'));
  assert.ok(setCookie.includes('HttpOnly'));

  // 3. Silent check WITH cookie -> mints 60s handoff ticket & 302s straight to /sso-handoff
  const chkOk = await worker.fetch(
    new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/sso/check?target=https%3A%2F%2Fminiinsurance-n1vy.onrender.com&returnTo=%2Fpolicies', {
      headers: { Cookie: 'vc_edge_rt=rt_edge_demo_123' },
    }),
    env,
    createCtx()
  );
  assert.equal(chkOk.status, 302);
  assert.equal(
    chkOk.headers.get('Location'),
    'https://miniinsurance-n1vy.onrender.com/sso-handoff?ticket=vcht_single_use_999&returnTo=%2Fpolicies'
  );

  // 4. Silent check WITHOUT cookie -> redirects to /sso-signin?checked=1 (zero loop)
  const chkMiss = await worker.fetch(
    new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/sso/check?target=https%3A%2F%2Fminiinsurance-n1vy.onrender.com&returnTo=%2F'),
    env,
    createCtx()
  );
  assert.equal(chkMiss.status, 302);
  assert.equal(
    chkMiss.headers.get('Location'),
    'https://miniinsurance-n1vy.onrender.com/sso-signin?checked=1&returnTo=%2F'
  );

  // 5. Logout revokes and clears cookie
  const loRes = await worker.fetch(
    new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/sso/logout?returnTo=https%3A%2F%2Fminipay-yvvf.onrender.com%2Fsso-signin%3Fchecked%3D1', {
      headers: { Cookie: 'vc_edge_rt=rt_edge_demo_123' },
    }),
    env,
    createCtx()
  );
  assert.equal(loRes.status, 302);
  assert.ok((loRes.headers.get('Set-Cookie') || '').includes('Max-Age=0'));
});

test('17. Cloudflare Free-Tier Auto-Stop Guard stops Workers, Workers AI, R2, and Kill Switch before any paid tier', async () => {
  const { __resetFreeTierGuardForTest } = await import('../src/freeTierGuard.js');
  __resetFreeTierGuardForTest();

  // 1. Telemetry endpoint reports $0 guarantee & configured caps
  const snapRes = await worker.fetch(
    new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/quota-guard'),
    { __SKIP_R2_LEDGER: '1', CF_FREE_MAX_DAILY_REQ: '2', CF_FREE_MAX_DAILY_AI_NEURONS: '500', CF_FREE_MAX_R2_BYTES: '50' },
    createCtx()
  );
  assert.equal(snapRes.status, 200);
  const snap = await snapRes.json();
  assert.equal(snap.guaranteedMonthlyCostUsd, 0);
  assert.equal(snap.quotas.workerDailyRequests.hardStopAt, 2);

  // 2. Manual Kill Switch immediately stops all services with 503
  const killRes = await worker.fetch(
    new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/sso/status'),
    { __SKIP_R2_LEDGER: '1', CF_KILL_SWITCH: '1' },
    createCtx()
  );
  assert.equal(killRes.status, 503);
  const killJson = await killRes.json();
  assert.equal(killJson.stopped, true);
  assert.equal(killJson.error, 'CLOUDFLARE_KILL_SWITCH_ACTIVE');

  // 3. Daily Workers cap auto-stops on the 3rd request (limit = 2)
  const capEnv = { __SKIP_R2_LEDGER: '1', CF_FREE_MAX_DAILY_REQ: '2' };
  const r1 = await worker.fetch(new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/sso/status'), capEnv, createCtx());
  const r2 = await worker.fetch(new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/sso/status'), capEnv, createCtx());
  const r3 = await worker.fetch(new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/sso/status'), capEnv, createCtx());
  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200);
  assert.equal(r3.status, 503);
  const r3Json = await r3.json();
  assert.equal(r3Json.error, 'CLOUDFLARE_FREE_TIER_STOPPED');
  assert.equal(r3Json.guaranteedCostUsd, 0);

  // 4. Workers AI cap auto-stops before calling env.AI.run()
  __resetFreeTierGuardForTest();
  let aiCalled = 0;
  const aiEnv = {
    __SKIP_R2_LEDGER: '1',
    CF_FREE_MAX_DAILY_AI_NEURONS: '400',
    AI: { async run() { aiCalled++; return { image: 'x'.repeat(300) }; } },
  };
  const aiRes = await worker.fetch(
    new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/ai/image', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prompt: 'test image' }),
    }),
    aiEnv,
    createCtx()
  );
  assert.equal(aiRes.status, 503);
  assert.equal(aiCalled, 0);
  const aiJson = await aiRes.json();
  assert.equal(aiJson.error, 'CLOUDFLARE_AI_FREE_TIER_STOPPED');

  // 5. R2 storage cap auto-stops upload before bucket.put()
  __resetFreeTierGuardForTest();
  let putCalled = 0;
  const r2Env = {
    __SKIP_R2_LEDGER: '1',
    CF_FREE_MAX_R2_BYTES: '10',
    MEDIA_BUCKET: { async put() { putCalled++; }, async get() { return null; } },
  };
  const svgB64 = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>').toString('base64');
  const r2Res = await worker.fetch(
    new Request('https://vinacore-edge-gateway.kientlt59.workers.dev/edge/media/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://minisso-pw2f.onrender.com' },
      body: JSON.stringify({ ownerType: 'avatar', ownerId: 'u1', fileName: 'a.svg', dataUrl: `data:image/svg+xml;base64,${svgB64}` }),
    }),
    r2Env,
    createCtx()
  );
  assert.equal(r2Res.status, 503);
  assert.equal(putCalled, 0);
  const r2Json = await r2Res.json();
  assert.equal(r2Json.error, 'CLOUDFLARE_R2_STORAGE_STOPPED');

  __resetFreeTierGuardForTest();
});
