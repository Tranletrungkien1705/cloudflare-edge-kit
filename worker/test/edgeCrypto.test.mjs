import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { APP_REGISTRY, APP_BY_KEY, resolveRoute } from '../src/index.js';
import {
  EPOCH_BUCKET_SECONDS,
  NONCE_CACHE_MAX_ENTRIES,
  clearNonceCache,
  createEdgeHandshake,
  decryptClientPayload,
  encryptClientPayload,
  fromBase64,
  toBase64,
  validateEpochDrift,
} from '../src/edgeCrypto.js';

const TEST_MASTER_KEY_B64 = toBase64(new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 17 + 42) & 0xff)));
const ALLOWED_ORIGIN = 'https://vinacore-portal.pages.dev';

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

async function doHandshake(env, origin = ALLOWED_ORIGIN) {
  const res = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/edge/handshake', {
      method: 'POST',
      headers: { Origin: origin },
    }),
    env,
    createCtx()
  );
  return { res, body: await res.json() };
}

test('1. APP_REGISTRY has 40 apps, fixed MiniNotify origin & ecosystem apps', () => {
  assert.equal(APP_REGISTRY.length, 40, `Expected 40 apps, got ${APP_REGISTRY.length}`);
  assert.ok(APP_BY_KEY.copilothub, 'Expected copilothub in APP_BY_KEY');
  assert.equal(APP_BY_KEY.notify.origin, 'https://mininotify-take.onrender.com');
  assert.equal(APP_BY_KEY.dropship.origin, 'https://dropshipopsvn.onrender.com');
  assert.equal(APP_BY_KEY.dropship.publicIsolated, true);
  assert.equal(APP_BY_KEY.veloca.origin, 'https://miniveloca-yyff.onrender.com');
  assert.equal(APP_BY_KEY.hcc.origin, 'https://minihcc-uwy3.onrender.com');
  assert.equal(APP_BY_KEY.devhub.origin, 'https://minidevhub-pxrc.onrender.com');

  for (const key of ['notify', 'dropship', 'veloca', 'hcc', 'devhub']) {
    const r = resolveRoute(`/${key}/api/v1/ping`, {});
    assert.ok(r, `Missing route for /${key}`);
    assert.equal(r.upstreamPath, '/api/v1/ping');
  }
});

test('2. Full Key-K Handshake -> AES-256-GCM Encrypt -> Worker Decrypt -> Upstream -> Worker Encrypt -> Browser Decrypt', async () => {
  let upstreamReq = null;
  let upstreamPlainBody = null;
  const env = {
    EDGE_PAYLOAD_KEY_K: TEST_MASTER_KEY_B64,
    __NONCE_CACHE: new Map(),
    __FETCH: async req => {
      upstreamReq = req;
      upstreamPlainBody = req.body ? await req.text() : null;
      return new Response(JSON.stringify({ orderId: 'SO-2026-999', received: JSON.parse(upstreamPlainBody), verified: true }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  };

  // A. Handshake succeeds for allowed origin and never exposes Master Key K
  const { res: hsRes, body: session } = await doHandshake(env);
  assert.equal(hsRes.status, 200);
  assert.equal(hsRes.headers.get('Cache-Control'), 'no-store');
  assert.ok(session.sid);
  assert.equal(session.ttlSec, 120);
  assert.ok(session.keyB64);
  assert.ok(session.sig);
  assert.notEqual(session.keyB64, TEST_MASTER_KEY_B64);

  // B. Encrypt request payload using ephemeral key & AAD
  const originalPayload = JSON.stringify({ sku: 'VC-EV-01', qty: 3, note: 'Đơn hàng bảo mật' });
  const { nonce, envelopeJson } = await encryptClientPayload({
    keyB64: session.keyB64,
    method: 'POST',
    upstreamPath: '/api/v1/orders',
    epoch: session.epoch,
    sid: session.sid,
    plaintext: originalPayload,
  });

  const apiRes = await worker.fetch(
    new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
      method: 'POST',
      headers: {
        Origin: ALLOWED_ORIGIN,
        'Content-Type': 'application/json',
        'X-Vina-Payload-Enc': 'v1',
        'X-Vina-Sid': session.sid,
        'X-Vina-Epoch': String(session.epoch),
        'X-Vina-Sig': session.sig,
        'X-Vina-Nonce': nonce,
      },
      body: envelopeJson,
    }),
    env,
    createCtx()
  );

  assert.equal(apiRes.status, 201);
  assert.equal(apiRes.headers.get('X-Vina-Payload-Enc'), 'v1');
  assert.equal(apiRes.headers.get('X-Edge-Cache'), 'BYPASS');
  assert.equal(apiRes.headers.get('Cache-Control'), 'no-store');

  // Verify upstream received clean decrypted JSON and signed X-Vina-Edge-Verified header
  assert.equal(upstreamPlainBody, originalPayload);
  assert.match(upstreamReq.headers.get('X-Vina-Edge-Verified') || '', /^v1\.[A-Za-z0-9\-_]+$/);
  assert.equal(upstreamReq.headers.get('X-Vina-Sig'), null);

  // Verify response body is ciphertext (not plaintext!) and decrypts cleanly on client
  const rawEncryptedResp = await apiRes.text();
  assert.ok(!rawEncryptedResp.includes('SO-2026-999'), 'Response must be encrypted at wire level');
  const decryptedRespText = await decryptClientPayload({
    keyB64: session.keyB64,
    method: 'POST',
    upstreamPath: '/api/v1/orders',
    epoch: session.epoch,
    sid: session.sid,
    envelopeJson: rawEncryptedResp,
  });
  const parsed = JSON.parse(decryptedRespText);
  assert.equal(parsed.orderId, 'SO-2026-999');
  assert.equal(parsed.received.note, 'Đơn hàng bảo mật');
});

test('3. Red-Team Adversarial Suite (12+ attack vectors against Edge Key-K Shield)', async () => {
  let upstreamHits = 0;
  let lastUpstreamHeaders = null;
  const env = {
    EDGE_PAYLOAD_KEY_K: TEST_MASTER_KEY_B64,
    __NONCE_CACHE: new Map(),
    __FETCH: async req => {
      upstreamHits++;
      lastUpstreamHeaders = req.headers;
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  };

  const { body: session } = await doHandshake(env);
  const makeEncHeaders = (nonce, extra = {}) => ({
    Origin: ALLOWED_ORIGIN,
    'Content-Type': 'application/json',
    'X-Vina-Payload-Enc': 'v1',
    'X-Vina-Sid': session.sid,
    'X-Vina-Epoch': String(session.epoch),
    'X-Vina-Sig': session.sig,
    'X-Vina-Nonce': nonce,
    ...extra,
  });

  // Attack 1: Tampered ciphertext bytes
  {
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      plaintext: '{"amount":100}',
    });
    const envObj = JSON.parse(envelopeJson);
    const ctBytes = fromBase64(envObj.ct);
    ctBytes[0] ^= 0xff; // Flip ciphertext byte
    envObj.ct = toBase64(ctBytes);

    const res = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: makeEncHeaders(nonce),
        body: JSON.stringify(envObj),
      }),
      env,
      createCtx()
    );
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, 'DECRYPTION_FAILED');
    assert.equal(upstreamHits, 0);
  }

  // Attack 2: Tampered AES-GCM Auth Tag (last byte of ct)
  {
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      plaintext: '{"amount":100}',
    });
    const envObj = JSON.parse(envelopeJson);
    const ctBytes = fromBase64(envObj.ct);
    ctBytes[ctBytes.length - 1] ^= 0x01; // Flip GCM tag bit
    envObj.ct = toBase64(ctBytes);

    const res = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: makeEncHeaders(nonce),
        body: JSON.stringify(envObj),
      }),
      env,
      createCtx()
    );
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, 'DECRYPTION_FAILED');
    assert.equal(upstreamHits, 0);
  }

  // Attack 3: AAD Path Swap attack (encrypt for /api/v1/orders, replay to /api/v1/admin/wipe)
  {
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      plaintext: '{"action":"create"}',
    });

    const res = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/admin/wipe', {
        method: 'POST',
        headers: makeEncHeaders(nonce),
        body: envelopeJson,
      }),
      env,
      createCtx()
    );
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, 'DECRYPTION_FAILED');
    assert.equal(upstreamHits, 0);
  }

  // Attack 4: AAD Method Swap attack (encrypt for POST, replay with PUT)
  {
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      plaintext: '{"action":"create"}',
    });

    const res = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'PUT',
        headers: makeEncHeaders(nonce),
        body: envelopeJson,
      }),
      env,
      createCtx()
    );
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, 'DECRYPTION_FAILED');
    assert.equal(upstreamHits, 0);
  }

  // Attack 5: Anti-Replay Nonce attack (same sid:nonce sent twice -> 401 REPLAY_DETECTED)
  {
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      plaintext: '{"once":true}',
    });

    const first = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: makeEncHeaders(nonce),
        body: envelopeJson,
      }),
      env,
      createCtx()
    );
    assert.equal(first.status, 200);
    assert.equal(upstreamHits, 1);

    const replay = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: makeEncHeaders(nonce),
        body: envelopeJson,
      }),
      env,
      createCtx()
    );
    assert.equal(replay.status, 401);
    assert.equal((await replay.json()).error, 'REPLAY_DETECTED');
    assert.equal(upstreamHits, 1);

    // Attack 6: Swap X-Vina-Nonce header while keeping old ciphertext/iv to evade replay cache
    const fakeNonceBytes = new Uint8Array(12).fill(0x55);
    const swappedReplay = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: makeEncHeaders(toBase64(fakeNonceBytes)),
        body: envelopeJson,
      }),
      env,
      createCtx()
    );
    assert.equal(swappedReplay.status, 401);
    assert.equal((await swappedReplay.json()).error, 'NONCE_IV_MISMATCH');
    assert.equal(upstreamHits, 1);
  }

  // Attack 7: Expired epoch (> 90s drift) and future epoch -> 401 EPOCH_EXPIRED
  {
    const oldMs = Date.now() - (EPOCH_BUCKET_SECONDS + 95) * 1000;
    const oldHs = await createEdgeHandshake(ALLOWED_ORIGIN, env, oldMs);
    assert.equal(oldHs.ok, true);
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: oldHs.body.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: oldHs.body.epoch,
      sid: oldHs.body.sid,
      plaintext: '{"old":true}',
    });
    const expiredRes = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: {
          Origin: ALLOWED_ORIGIN,
          'Content-Type': 'application/json',
          'X-Vina-Payload-Enc': 'v1',
          'X-Vina-Sid': oldHs.body.sid,
          'X-Vina-Epoch': String(oldHs.body.epoch),
          'X-Vina-Sig': oldHs.body.sig,
          'X-Vina-Nonce': nonce,
        },
        body: envelopeJson,
      }),
      env,
      createCtx()
    );
    assert.equal(expiredRes.status, 401);
    assert.equal((await expiredRes.json()).error, 'EPOCH_EXPIRED');

    // Also test exact boundary: drift 90s ok, drift 91s rejected
    const baseBucket = 1000;
    const bucketEndSec = (baseBucket + 1) * EPOCH_BUCKET_SECONDS;
    assert.equal(validateEpochDrift(baseBucket, (bucketEndSec + 90) * 1000).valid, true);
    assert.equal(validateEpochDrift(baseBucket, (bucketEndSec + 91) * 1000).valid, false);
    assert.equal(validateEpochDrift(baseBucket, (baseBucket * EPOCH_BUCKET_SECONDS - 91) * 1000).valid, false);
  }

  // Attack 8: Forged HMAC signature -> 401 INVALID_SIGNATURE
  {
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      plaintext: '{"forged":true}',
    });
    const forgedSig = 'A'.repeat(43);
    const res = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: makeEncHeaders(nonce, { 'X-Vina-Sig': forgedSig }),
        body: envelopeJson,
      }),
      env,
      createCtx()
    );
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, 'INVALID_SIGNATURE');
  }

  // Attack 9: Cross-origin session misuse (session issued for ALLOWED_ORIGIN used with different Origin) -> 401 INVALID_SIGNATURE
  {
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      plaintext: '{"cross":true}',
    });
    const res = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: makeEncHeaders(nonce, { Origin: 'https://minidms-v2.onrender.com' }),
        body: envelopeJson,
      }),
      env,
      createCtx()
    );
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, 'INVALID_SIGNATURE');
  }

  // Attack 10: Unallowed origin handshake -> 403 ORIGIN_NOT_ALLOWED & no CORS header
  {
    const evilRes = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/edge/handshake', {
        method: 'POST',
        headers: { Origin: 'https://attacker.pages.dev' },
      }),
      env,
      createCtx()
    );
    assert.equal(evilRes.status, 403);
    assert.equal(evilRes.headers.get('Access-Control-Allow-Origin'), null);
    assert.equal((await evilRes.json()).error, 'ORIGIN_NOT_ALLOWED');

    const noOriginRes = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/edge/handshake', { method: 'POST' }),
      env,
      createCtx()
    );
    assert.equal(noOriginRes.status, 403);
  }

  // Attack 11: Strict-mode plaintext bypass -> 403 EDGE_PAYLOAD_REQUIRED; /healthz & /edge/* exempt
  {
    const strictEnv = { ...env, REQUIRE_ENCRYPTED_PAYLOAD: '1' };
    const plainApiRes = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: { Origin: ALLOWED_ORIGIN, 'Content-Type': 'application/json' },
        body: '{"bypass":true}',
      }),
      strictEnv,
      createCtx()
    );
    assert.equal(plainApiRes.status, 403);
    assert.equal((await plainApiRes.json()).error, 'EDGE_PAYLOAD_REQUIRED');

    const healthRes = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/healthz'),
      strictEnv,
      createCtx()
    );
    assert.equal(healthRes.status, 200);

    const statusRes = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/edge/status'),
      strictEnv,
      createCtx()
    );
    assert.equal(statusRes.status, 200);
  }

  // Attack 12: Client spoofing X-Vina-Edge-Verified in plaintext compatibility mode -> stripped before upstream!
  {
    const spoofRes = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Vina-Edge-Verified': 'v1.forged-attacker-sig',
        },
        body: '{"hello":"world"}',
      }),
      env,
      createCtx()
    );
    assert.equal(spoofRes.status, 200);
    assert.equal(lastUpstreamHeaders.get('X-Vina-Edge-Verified'), null);
  }

  // Attack 13: Missing Master Key K fails closed safely (503) without crashing or weakening crypto
  {
    const noKeyEnv = {
      __FETCH: async () => new Response('{"ok":true}', { status: 200, headers: { 'Content-Type': 'application/json' } }),
    };
    const hsMissing = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/edge/handshake', {
        method: 'POST',
        headers: { Origin: ALLOWED_ORIGIN },
      }),
      noKeyEnv,
      createCtx()
    );
    assert.equal(hsMissing.status, 503);
    assert.equal((await hsMissing.json()).error, 'EDGE_KEY_NOT_CONFIGURED');

    const encMissing = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: {
          Origin: ALLOWED_ORIGIN,
          'X-Vina-Payload-Enc': 'v1',
          'X-Vina-Sid': 'sid-12345678',
          'X-Vina-Epoch': '1',
          'X-Vina-Sig': 'x',
          'X-Vina-Nonce': 'AAAAAAAAAAAAAAAA',
        },
        body: '{}',
      }),
      noKeyEnv,
      createCtx()
    );
    assert.equal(encMissing.status, 503);
    assert.equal((await encMissing.json()).error, 'EDGE_KEY_NOT_CONFIGURED');
  }

  // Attack 14: Nonce cache remains strictly bounded under flood
  {
    const floodCache = new Map();
    const floodEnv = { ...env, __NONCE_CACHE: floodCache };
    const { body: floodHs } = await doHandshake(floodEnv);
    clearNonceCache(floodEnv);
    for (let i = 0; i < NONCE_CACHE_MAX_ENTRIES + 50; i++) {
      floodCache.set(`sid:${i}`, Date.now() + 60_000);
    }
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: floodHs.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: floodHs.epoch,
      sid: floodHs.sid,
      plaintext: '{"flood":1}',
    });
    const r = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: {
          Origin: ALLOWED_ORIGIN,
          'Content-Type': 'application/json',
          'X-Vina-Payload-Enc': 'v1',
          'X-Vina-Sid': floodHs.sid,
          'X-Vina-Epoch': String(floodHs.epoch),
          'X-Vina-Sig': floodHs.sig,
          'X-Vina-Nonce': nonce,
        },
        body: envelopeJson,
      }),
      floodEnv,
      createCtx()
    );
    assert.equal(r.status, 200);
    assert.ok(floodCache.size <= NONCE_CACHE_MAX_ENTRIES);
  }
});

test('4. Performance Benchmark: 100 full AES-256-GCM encrypt->worker->decrypt cycles average < 2ms/op', async () => {
  const env = {
    EDGE_PAYLOAD_KEY_K: TEST_MASTER_KEY_B64,
    __NONCE_CACHE: new Map(),
    __FETCH: async req => {
      const body = await req.text();
      return new Response(body, {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  };

  const { body: session } = await doHandshake(env);
  const samplePayload = JSON.stringify({ id: 42, items: [{ sku: 'HYUNDAI-TUCSON', qty: 2, price: 850000000 }] });

  // Warmup
  for (let i = 0; i < 5; i++) {
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      plaintext: samplePayload,
    });
    const res = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: {
          Origin: ALLOWED_ORIGIN,
          'Content-Type': 'application/json',
          'X-Vina-Payload-Enc': 'v1',
          'X-Vina-Sid': session.sid,
          'X-Vina-Epoch': String(session.epoch),
          'X-Vina-Sig': session.sig,
          'X-Vina-Nonce': nonce,
        },
        body: envelopeJson,
      }),
      env,
      createCtx()
    );
    await decryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      envelopeJson: await res.text(),
    });
  }

  const cycles = 100;
  const start = performance.now();
  for (let i = 0; i < cycles; i++) {
    const { nonce, envelopeJson } = await encryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      plaintext: samplePayload,
    });
    const res = await worker.fetch(
      new Request('https://edge.vinacore.pages.dev/dms/api/v1/orders', {
        method: 'POST',
        headers: {
          Origin: ALLOWED_ORIGIN,
          'Content-Type': 'application/json',
          'X-Vina-Payload-Enc': 'v1',
          'X-Vina-Sid': session.sid,
          'X-Vina-Epoch': String(session.epoch),
          'X-Vina-Sig': session.sig,
          'X-Vina-Nonce': nonce,
        },
        body: envelopeJson,
      }),
      env,
      createCtx()
    );
    assert.equal(res.status, 200);
    const dec = await decryptClientPayload({
      keyB64: session.keyB64,
      method: 'POST',
      upstreamPath: '/api/v1/orders',
      epoch: session.epoch,
      sid: session.sid,
      envelopeJson: await res.text(),
    });
    assert.equal(dec.length, samplePayload.length);
  }
  const elapsedMs = performance.now() - start;
  const avgMs = elapsedMs / cycles;
  console.log(`[Benchmark] Edge Key-K 100 full round-trip cycles: total=${elapsedMs.toFixed(2)}ms, avg=${avgMs.toFixed(3)}ms/op`);
  assert.ok(avgMs < 2.0, `Expected < 2.0ms/op, got ${avgMs.toFixed(3)}ms/op`);
});
