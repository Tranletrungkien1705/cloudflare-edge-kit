/**
 * VinaCore Cloud — Cloudflare Edge Key-K Cryptographic Payload Shield
 *
 * High-speed hardware-accelerated Web Crypto module (crypto.subtle):
 *   - Master Key K lives exclusively in Cloudflare Worker Secret `env.EDGE_PAYLOAD_KEY_K`.
 *   - HKDF-SHA256(K, sid || epoch || origin) ephemeral session key derivation (120s time bucket).
 *   - HMAC-SHA256(K, sid || epoch || origin) constant-time handshake & request signature.
 *   - AES-256-GCM AEAD request decryption & response encryption with AAD = METHOD|UPSTREAM_PATH|EPOCH|SID.
 *   - Bounded O(1) in-memory anti-replay nonce cache (`sid:nonce`).
 */

export const EPOCH_BUCKET_SECONDS = 120;
export const MAX_EPOCH_DRIFT_SECONDS = 90;
export const NONCE_CACHE_MAX_ENTRIES = 10_000;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();
const HKDF_SALT = TEXT_ENCODER.encode('vinacore-edge-hkdf-v1');

const masterKeyCache = new Map();
const ephemeralKeyCache = new Map();
const clientAesKeyCache = new Map();
const globalNonceStore = new Map();

export function toBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < arr.length; i += chunk) {
    bin += String.fromCharCode(...arr.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function fromBase64(str) {
  if (typeof str !== 'string' || !str) return null;
  const clean = str.trim().replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/=]+$/.test(clean)) return null;
  const padLen = (4 - (clean.length % 4)) % 4;
  try {
    const bin = atob(clean + '='.repeat(padLen));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function toBase64Url(bytes) {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function constantTimeBytesEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function normalizeMasterKeyBytes(rawSecret) {
  const trimmed = String(rawSecret || '').trim();
  if (!trimmed) return null;

  if (/^[A-Za-z0-9+/=]{43,44}$/.test(trimmed)) {
    const decoded = fromBase64(trimmed);
    if (decoded && decoded.length === 32) return decoded;
  }

  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    const hexBytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      hexBytes[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
    }
    return hexBytes;
  }

  const digest = await crypto.subtle.digest('SHA-256', TEXT_ENCODER.encode(trimmed));
  return new Uint8Array(digest);
}

async function getMasterKeyMaterial(env) {
  const rawSecret = env?.EDGE_PAYLOAD_KEY_K;
  if (typeof rawSecret !== 'string' || !rawSecret.trim()) {
    return null;
  }

  const cacheKey = rawSecret.trim();
  let cached = masterKeyCache.get(cacheKey);
  if (cached) return cached;

  const keyBytes = await normalizeMasterKeyBytes(cacheKey);
  if (!keyBytes) return null;

  const [hkdfBaseKey, hmacKey] = await Promise.all([
    crypto.subtle.importKey('raw', keyBytes, 'HKDF', false, ['deriveBits', 'deriveKey']),
    crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
  ]);

  const entry = { id: toBase64Url(keyBytes.subarray(0, 8)), keyBytes, hkdfBaseKey, hmacKey };
  if (masterKeyCache.size >= 16) {
    const oldestKey = masterKeyCache.keys().next().value;
    masterKeyCache.delete(oldestKey);
  }
  masterKeyCache.set(cacheKey, entry);
  return entry;
}

export function getEpochBucket(nowMs = Date.now()) {
  const nowSec = Math.floor(nowMs / 1000);
  return Math.floor(nowSec / EPOCH_BUCKET_SECONDS);
}

export function validateEpochDrift(epochRaw, nowMs = Date.now()) {
  const str = String(epochRaw ?? '').trim();
  if (!/^\d{1,12}$/.test(str)) {
    return { valid: false, epoch: -1, driftSec: Number.POSITIVE_INFINITY };
  }
  const epochNum = Number(str);
  if (!Number.isSafeInteger(epochNum) || epochNum < 0) {
    return { valid: false, epoch: -1, driftSec: Number.POSITIVE_INFINITY };
  }

  const nowSec = Math.floor(nowMs / 1000);
  const bucketStart = epochNum * EPOCH_BUCKET_SECONDS;
  const bucketEnd = bucketStart + EPOCH_BUCKET_SECONDS;

  let driftSec = 0;
  if (nowSec < bucketStart) {
    driftSec = bucketStart - nowSec;
  } else if (nowSec >= bucketEnd) {
    driftSec = nowSec - bucketEnd;
  }

  return {
    valid: driftSec <= MAX_EPOCH_DRIFT_SECONDS,
    epoch: epochNum,
    driftSec,
  };
}

export function buildSessionContext(sid, epoch, origin) {
  return `${sid}|${epoch}|${origin}`;
}

export function buildPayloadAad(method, upstreamPath, epoch, sid) {
  return TEXT_ENCODER.encode(`${String(method || 'GET').toUpperCase()}|${upstreamPath}|${epoch}|${sid}`);
}

async function deriveEphemeralSessionKey(masterMat, sid, epoch, origin, precomputedSigBytes = null) {
  const cacheKey = `${masterMat.id}|${sid}|${epoch}|${origin}`;
  const cached = ephemeralKeyCache.get(cacheKey);
  if (cached) return cached;

  const info = TEXT_ENCODER.encode(buildSessionContext(sid, epoch, origin));
  const [rawBits, sigBuf] = precomputedSigBytes
    ? [
        await crypto.subtle.deriveBits(
          { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info },
          masterMat.hkdfBaseKey,
          256
        ),
        precomputedSigBytes,
      ]
    : await Promise.all([
        crypto.subtle.deriveBits(
          { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info },
          masterMat.hkdfBaseKey,
          256
        ),
        crypto.subtle.sign('HMAC', masterMat.hmacKey, info),
      ]);

  const keyBytes = new Uint8Array(rawBits);
  const sigBytes = sigBuf instanceof Uint8Array ? sigBuf : new Uint8Array(sigBuf);
  const aesKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const result = { aesKey, keyB64: toBase64(keyBytes), sigBytes, sig: toBase64Url(sigBytes) };
  if (ephemeralKeyCache.size >= 512) {
    const oldest = ephemeralKeyCache.keys().next().value;
    ephemeralKeyCache.delete(oldest);
  }
  ephemeralKeyCache.set(cacheKey, result);
  return result;
}

export async function signEdgeVerifiedHeader(env, method, upstreamPath, epoch, sid) {
  const masterMat = await getMasterKeyMaterial(env);
  if (!masterMat) return null;
  const payload = TEXT_ENCODER.encode(
    `edge-verified|${String(method || 'GET').toUpperCase()}|${upstreamPath}|${epoch}|${sid}`
  );
  const mac = await crypto.subtle.sign('HMAC', masterMat.hmacKey, payload);
  return `v1.${toBase64Url(new Uint8Array(mac))}`;
}

function getNonceStore(env) {
  return env?.__NONCE_CACHE instanceof Map ? env.__NONCE_CACHE : globalNonceStore;
}

export function checkAndRecordNonce(env, sid, nonce, nowMs = Date.now()) {
  const store = getNonceStore(env);
  const key = `${sid}:${nonce}`;
  const existingExp = store.get(key);
  if (existingExp && existingExp > nowMs) {
    return false;
  }
  if (existingExp) {
    store.delete(key);
  }

  if (store.size >= NONCE_CACHE_MAX_ENTRIES) {
    for (const [k, exp] of store.entries()) {
      if (exp <= nowMs) store.delete(k);
    }
    if (store.size >= NONCE_CACHE_MAX_ENTRIES) {
      let drop = Math.ceil(NONCE_CACHE_MAX_ENTRIES * 0.1);
      for (const k of store.keys()) {
        store.delete(k);
        if (--drop <= 0) break;
      }
    }
  }

  const ttlMs = (EPOCH_BUCKET_SECONDS + MAX_EPOCH_DRIFT_SECONDS) * 1000;
  store.set(key, nowMs + ttlMs);
  return true;
}

export function clearNonceCache(env) {
  getNonceStore(env).clear();
}

export async function createEdgeHandshake(origin, env, nowMs = Date.now()) {
  const masterMat = await getMasterKeyMaterial(env);
  if (!masterMat) {
    return { ok: false, status: 503, error: 'EDGE_KEY_NOT_CONFIGURED' };
  }

  const sidBytes = new Uint8Array(16);
  crypto.getRandomValues(sidBytes);
  const sid = toBase64Url(sidBytes);
  const epoch = getEpochBucket(nowMs);

  const derived = await deriveEphemeralSessionKey(masterMat, sid, epoch, origin);

  return {
    ok: true,
    status: 200,
    body: {
      sid,
      epoch,
      ttlSec: EPOCH_BUCKET_SECONDS,
      keyB64: derived.keyB64,
      sig: derived.sig,
    },
  };
}

export async function verifyAndDecryptEdgeRequest(request, upstreamPath, url, env, isAllowedOriginFn, nowMs = Date.now()) {
  const encVersion = request.headers.get('X-Vina-Payload-Enc');
  if (encVersion !== 'v1') {
    return { ok: false, status: 400, error: 'UNSUPPORTED_ENVELOPE_VERSION' };
  }

  const masterMat = await getMasterKeyMaterial(env);
  if (!masterMat) {
    return { ok: false, status: 503, error: 'EDGE_KEY_NOT_CONFIGURED' };
  }

  const sid = (request.headers.get('X-Vina-Sid') || '').trim();
  const epochRaw = (request.headers.get('X-Vina-Epoch') || '').trim();
  const sig = (request.headers.get('X-Vina-Sig') || '').trim();
  const nonce = (request.headers.get('X-Vina-Nonce') || '').trim();

  if (!sid || sid.length < 8 || sid.length > 128) {
    return { ok: false, status: 401, error: 'INVALID_SID' };
  }
  if (!nonce || nonce.length < 12 || nonce.length > 128) {
    return { ok: false, status: 401, error: 'INVALID_NONCE' };
  }

  const nonceBytes = fromBase64(nonce);
  if (!nonceBytes || nonceBytes.length < 12) {
    return { ok: false, status: 401, error: 'INVALID_NONCE' };
  }

  const rawOriginHeader = request.headers.get('Origin');
  if (rawOriginHeader && !isAllowedOriginFn(rawOriginHeader, env)) {
    return { ok: false, status: 403, error: 'ORIGIN_NOT_ALLOWED' };
  }
  const sessionOrigin = rawOriginHeader ? rawOriginHeader.trim() : url.origin;

  const epochCheck = validateEpochDrift(epochRaw, nowMs);
  if (!epochCheck.valid) {
    return { ok: false, status: 401, error: 'EPOCH_EXPIRED' };
  }

  const sigBytes = fromBase64(sig);
  if (!sigBytes || sigBytes.length !== 32) {
    return { ok: false, status: 401, error: 'INVALID_SIGNATURE' };
  }

  const cacheKey = `${masterMat.id}|${sid}|${epochCheck.epoch}|${sessionOrigin}`;
  let derived = ephemeralKeyCache.get(cacheKey);
  if (derived) {
    if (!constantTimeBytesEqual(sigBytes, derived.sigBytes)) {
      return { ok: false, status: 401, error: 'INVALID_SIGNATURE' };
    }
  } else {
    const data = TEXT_ENCODER.encode(buildSessionContext(sid, epochCheck.epoch, sessionOrigin));
    const sigValid = await crypto.subtle.verify('HMAC', masterMat.hmacKey, sigBytes, data);
    if (!sigValid) {
      return { ok: false, status: 401, error: 'INVALID_SIGNATURE' };
    }
    derived = await deriveEphemeralSessionKey(masterMat, sid, epochCheck.epoch, sessionOrigin, sigBytes);
  }

  if (!checkAndRecordNonce(env, sid, nonce, nowMs)) {
    return { ok: false, status: 401, error: 'REPLAY_DETECTED' };
  }

  const aad = buildPayloadAad(request.method, upstreamPath, epochCheck.epoch, sid);

  let decryptedBody = undefined;
  const hasBodyMethod = request.method !== 'GET' && request.method !== 'HEAD';
  if (hasBodyMethod && request.body) {
    const rawText = await request.text();
    if (rawText.length > 0) {
      let envelope;
      try {
        envelope = JSON.parse(rawText);
      } catch {
        return { ok: false, status: 400, error: 'INVALID_ENVELOPE_JSON' };
      }

      if (!envelope || envelope.v !== 1 || typeof envelope.iv !== 'string' || typeof envelope.ct !== 'string') {
        return { ok: false, status: 400, error: 'INVALID_ENVELOPE_SCHEMA' };
      }

      const ivBytes = fromBase64(envelope.iv);
      const ctBytes = fromBase64(envelope.ct);
      if (!ivBytes || ivBytes.length !== 12 || !ctBytes || ctBytes.length < 16) {
        return { ok: false, status: 401, error: 'INVALID_CIPHERTEXT' };
      }

      // Bind header nonce to authenticated envelope IV so captured ciphertext cannot be replayed with swapped nonce
      if (!constantTimeBytesEqual(nonceBytes, ivBytes)) {
        return { ok: false, status: 401, error: 'NONCE_IV_MISMATCH' };
      }

      try {
        const plainBuf = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: ivBytes, additionalData: aad },
          derived.aesKey,
          ctBytes
        );
        decryptedBody = TEXT_DECODER.decode(plainBuf);
      } catch {
        return { ok: false, status: 401, error: 'DECRYPTION_FAILED' };
      }
    }
  }

  const verifiedMac = await crypto.subtle.sign(
    'HMAC',
    masterMat.hmacKey,
    TEXT_ENCODER.encode(`edge-verified|${request.method.toUpperCase()}|${upstreamPath}|${epochCheck.epoch}|${sid}`)
  );

  return {
    ok: true,
    sid,
    epoch: epochCheck.epoch,
    origin: sessionOrigin,
    aesKey: derived.aesKey,
    aad,
    decryptedBody,
    edgeVerifiedHeader: `v1.${toBase64Url(new Uint8Array(verifiedMac))}`,
  };
}

export async function encryptEdgeJsonResponse(upstreamRes, session) {
  const ctHeader = (upstreamRes.headers.get('Content-Type') || '').toLowerCase();
  const isDeclaredJson = ctHeader.includes('application/json') || ctHeader.includes('+json');

  const rawBytes = new Uint8Array(await upstreamRes.arrayBuffer());
  if (!isDeclaredJson && ctHeader !== '') {
    return { encrypted: false, rawBytes };
  }

  if (!isDeclaredJson) {
    const preview = TEXT_DECODER.decode(rawBytes.subarray(0, 64)).trimStart();
    if (!preview.startsWith('{') && !preview.startsWith('[')) {
      return { encrypted: false, rawBytes };
    }
  }

  const respIv = new Uint8Array(12);
  crypto.getRandomValues(respIv);
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: respIv, additionalData: session.aad },
    session.aesKey,
    rawBytes
  );

  return {
    encrypted: true,
    bodyJson: JSON.stringify({
      v: 1,
      iv: toBase64(respIv),
      ct: toBase64(new Uint8Array(cipherBuf)),
    }),
  };
}

async function getClientAesKey(keyB64) {
  let aesKey = clientAesKeyCache.get(keyB64);
  if (aesKey) return aesKey;
  const keyBytes = fromBase64(keyB64);
  if (!keyBytes || keyBytes.length !== 32) {
    throw new Error('Invalid ephemeral key length');
  }
  aesKey = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  if (clientAesKeyCache.size >= 64) {
    clientAesKeyCache.delete(clientAesKeyCache.keys().next().value);
  }
  clientAesKeyCache.set(keyB64, aesKey);
  return aesKey;
}

/**
 * Helper used by both browser client & automated verification suites.
 */
export async function encryptClientPayload({ keyB64, method, upstreamPath, epoch, sid, plaintext }) {
  const aesKey = await getClientAesKey(keyB64);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const aad = buildPayloadAad(method, upstreamPath, epoch, sid);
  const plainBytes = typeof plaintext === 'string' ? TEXT_ENCODER.encode(plaintext) : new Uint8Array(plaintext);
  const ctBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, plainBytes);
  const ivB64 = toBase64(iv);
  return {
    nonce: ivB64,
    envelopeJson: JSON.stringify({ v: 1, iv: ivB64, ct: toBase64(new Uint8Array(ctBuf)) }),
  };
}

export async function decryptClientPayload({ keyB64, method, upstreamPath, epoch, sid, envelopeJson }) {
  const aesKey = await getClientAesKey(keyB64);
  const envObj = typeof envelopeJson === 'string' ? JSON.parse(envelopeJson) : envelopeJson;
  const iv = fromBase64(envObj.iv);
  const ct = fromBase64(envObj.ct);
  if (!iv || iv.length !== 12 || !ct || ct.length < 16) {
    throw new Error('Invalid ciphertext envelope');
  }
  const aad = buildPayloadAad(method, upstreamPath, epoch, sid);
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct);
  return TEXT_DECODER.decode(plainBuf);
}
