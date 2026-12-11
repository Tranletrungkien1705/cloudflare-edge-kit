/**
 * VinaCore Cloud — Cloudflare R2 Edge Media Storage Handler
 * Routes:
 *   POST   /edge/media/upload  -> Upload Base64 dataUrl to R2 (0 KB RAM on Render)
 *   GET    /edge/media/:key    -> Serve from Cloudflare Edge Cache + R2 (immutable 1-year CDN cache)
 *   DELETE /edge/media/:key    -> Delete from R2 + purge Edge Cache
 */

const ALLOWED_MIME = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/svg+xml',
]);

const MIME_EXT = {
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'image/webp': 'webp',
  'image/gif': 'gif',
  'image/svg+xml': 'svg',
};

const MAX_BYTES = 5 * 1024 * 1024; // 5 MB

function sanitizeSegment(raw, fallback = 'misc') {
  const clean = String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 32);
  return clean || fallback;
}

function decodeBase64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function parseDataUrl(dataUrl) {
  if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:')) {
    return { ok: false, error: 'Định dạng dataUrl không hợp lệ.' };
  }
  const commaIdx = dataUrl.indexOf(',');
  if (commaIdx < 0) return { ok: false, error: 'Thiếu dữ liệu ảnh base64.' };
  const meta = dataUrl.slice(5, commaIdx);
  const payload = dataUrl.slice(commaIdx + 1).trim();
  const isBase64 = /;base64$/i.test(meta);
  const contentType = meta.replace(/;base64$/i, '').split(';')[0].trim().toLowerCase();

  if (!ALLOWED_MIME.has(contentType)) {
    return { ok: false, error: `Định dạng ảnh không được hỗ trợ (${contentType}). Chỉ chấp nhận PNG, JPEG, WebP, GIF, SVG.` };
  }
  if (!isBase64) {
    return { ok: false, error: 'Chỉ hỗ trợ ảnh mã hóa Base64.' };
  }
  let bytes;
  try {
    bytes = decodeBase64ToBytes(payload);
  } catch {
    return { ok: false, error: 'Dữ liệu Base64 bị lỗi.' };
  }
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_BYTES) {
    return { ok: false, error: 'Kích thước ảnh phải từ 1 byte đến tối đa 5MB.' };
  }
  return { ok: true, contentType, bytes };
}

function isAuthorizedWrite(request, env, isAllowedOrigin) {
  const requiredKey = env?.MEDIA_UPLOAD_KEY ? String(env.MEDIA_UPLOAD_KEY).trim() : '';
  if (requiredKey) {
    const provided = request.headers.get('X-Vina-Media-Key') || '';
    if (provided === requiredKey) return true;
  }
  const origin = request.headers.get('Origin') || '';
  if (origin && isAllowedOrigin(origin, env)) return true;
  // Allow same-origin / server-to-server calls when MEDIA_UPLOAD_KEY is not enforced
  return !requiredKey;
}

export async function handleEdgeMediaRequest(request, url, env, ctx, { applyCorsAndSecurity, isAllowedOrigin, edgeCache }) {
  const jsonResp = (body, status = 200) => {
    const h = new Headers({
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    applyCorsAndSecurity(h, request, env);
    return new Response(JSON.stringify(body), { status, headers: h });
  };

  if (!env?.MEDIA_BUCKET) {
    return jsonResp({
      error: 'R2_NOT_CONFIGURED',
      message: 'Cloudflare R2 bucket (MEDIA_BUCKET) chưa được gắn trong wrangler.toml. Hệ thống sẽ tự động dùng DB fallback.',
    }, 503);
  }

  // POST /edge/media/upload
  if (url.pathname === '/edge/media/upload' && request.method === 'POST') {
    if (!isAuthorizedWrite(request, env, isAllowedOrigin)) {
      return jsonResp({ error: 'FORBIDDEN', message: 'Nguồn gốc hoặc khóa tải ảnh không hợp lệ.' }, 403);
    }
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResp({ error: 'INVALID_JSON', message: 'Payload JSON không hợp lệ.' }, 400);
    }

    const parsed = parseDataUrl(body?.dataUrl);
    if (!parsed.ok) {
      return jsonResp({ error: 'INVALID_IMAGE', message: parsed.error }, 400);
    }

    const ownerType = sanitizeSegment(body?.ownerType, 'media');
    const ownerId = sanitizeSegment(body?.ownerId, 'shared');
    const ext = MIME_EXT[parsed.contentType] || 'bin';
    const rand = (globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`).replace(/-/g, '').slice(0, 16);
    const key = `${ownerType}/${ownerId}-${rand}.${ext}`;

    await env.MEDIA_BUCKET.put(key, parsed.bytes, {
      httpMetadata: { contentType: parsed.contentType },
      customMetadata: {
        ownerType,
        ownerId,
        fileName: String(body?.fileName || '').slice(0, 120),
        uploadedAtUtc: new Date().toISOString(),
      },
    });

    const publicBase = (env?.MEDIA_PUBLIC_BASE_URL || url.origin).replace(/\/+$/, '');
    const publicUrl = `${publicBase}/edge/media/${key}`;

    return jsonResp({
      id: key,
      url: publicUrl,
      contentType: parsed.contentType,
      size: parsed.bytes.byteLength,
      storage: 'cloudflare-r2',
    }, 200);
  }

  // Extract key from /edge/media/{key}
  const key = decodeURIComponent(url.pathname.slice('/edge/media/'.length)).replace(/^\/+/, '');
  if (!key || key.includes('..') || key.length > 200) {
    return jsonResp({ error: 'INVALID_KEY', message: 'Khóa ảnh không hợp lệ.' }, 400);
  }

  // GET /edge/media/{key}
  if (request.method === 'GET' || request.method === 'HEAD') {
    const cacheKey = new Request(`${url.origin}/edge/media/${key}`, { method: 'GET' });
    if (edgeCache && request.method === 'GET') {
      const cached = await edgeCache.match(cacheKey);
      if (cached) {
        const hitH = new Headers(cached.headers);
        applyCorsAndSecurity(hitH, request, env);
        hitH.set('X-Edge-Cache', 'HIT');
        hitH.set('X-Media-Storage', 'cloudflare-r2');
        return new Response(cached.body, { status: cached.status, headers: hitH });
      }
    }

    const obj = await env.MEDIA_BUCKET.get(key);
    if (!obj) {
      return jsonResp({ error: 'NOT_FOUND', message: 'Không tìm thấy ảnh trên Cloudflare R2.' }, 404);
    }

    const ct = obj.httpMetadata?.contentType || 'application/octet-stream';
    const headers = new Headers({
      'Content-Type': ct,
      'Cache-Control': 'public, max-age=31536000, immutable',
      'X-Content-Type-Options': 'nosniff',
      'X-Media-Storage': 'cloudflare-r2',
      'X-Edge-Cache': 'MISS',
    });
    if (ct === 'image/svg+xml') {
      headers.set('Content-Security-Policy', "sandbox; default-src 'none'; style-src 'unsafe-inline'");
    }
    if (obj.httpEtag) headers.set('ETag', obj.httpEtag);

    const bytes = await obj.arrayBuffer();
    if (edgeCache && request.method === 'GET' && ctx?.waitUntil) {
      const cacheHeaders = new Headers(headers);
      ctx.waitUntil(edgeCache.put(cacheKey, new Response(bytes, { status: 200, headers: cacheHeaders })));
    }

    applyCorsAndSecurity(headers, request, env);
    return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
  }

  // DELETE /edge/media/{key}
  if (request.method === 'DELETE') {
    if (!isAuthorizedWrite(request, env, isAllowedOrigin)) {
      return jsonResp({ error: 'FORBIDDEN', message: 'Không có quyền xóa ảnh.' }, 403);
    }
    await env.MEDIA_BUCKET.delete(key);
    if (edgeCache?.delete && ctx?.waitUntil) {
      ctx.waitUntil(edgeCache.delete(new Request(`${url.origin}/edge/media/${key}`, { method: 'GET' })));
    }
    const h = new Headers({ 'Cache-Control': 'no-store' });
    applyCorsAndSecurity(h, request, env);
    return new Response(null, { status: 204, headers: h });
  }

  return jsonResp({ error: 'METHOD_NOT_ALLOWED' }, 405);
}
