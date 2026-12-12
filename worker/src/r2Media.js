/**
 * VinaCore Cloud — Cloudflare R2 Edge Media & Enterprise File Storage Handler
 * Free Tier: 10 GB/month storage, 0 egress fees, 1M Class A + 10M Class B ops/month.
 * Routes:
 *   GET    /edge/media/status  -> Check R2 bucket availability & limits
 *   POST   /edge/media/upload  -> Upload multipart/form-data OR Base64 JSON dataUrl to R2 (0 KB RAM/DB on Render)
 *   GET    /edge/media/:key    -> Serve from Cloudflare Edge Cache + R2 (inline preview or ?download=1 attachment)
 *   DELETE /edge/media/:key    -> Delete from R2 + purge Edge Cache
 */

import {
  buildFreeTierStoppedResponse,
  consumeR2ReadBudget,
  consumeR2WriteBudget,
  recordR2DeleteBytes,
} from './freeTierGuard.js';

const ALLOWED_MIME = new Set([
  // Images
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/svg+xml',
  // Documents & Archives
  'application/pdf',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.ms-excel',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.ms-powerpoint',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  'text/plain',
  'text/csv',
  'application/json',
  'application/xml',
  'text/xml',
  'application/zip',
  'application/x-zip-compressed',
  // Audio & Video
  'audio/mpeg',
  'audio/mp3',
  'audio/wav',
  'audio/x-wav',
  'audio/ogg',
  'audio/mp4',
  'audio/x-m4a',
  'audio/webm',
  'video/webm',
  'video/mp4',
]);

const MIME_EXT = {
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'image/webp': 'webp',
  'image/gif': 'gif',
  'image/svg+xml': 'svg',
  'application/pdf': 'pdf',
  'application/msword': 'doc',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'docx',
  'application/vnd.ms-excel': 'xls',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': 'xlsx',
  'application/vnd.ms-powerpoint': 'ppt',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation': 'pptx',
  'text/plain': 'txt',
  'text/csv': 'csv',
  'application/json': 'json',
  'application/xml': 'xml',
  'text/xml': 'xml',
  'application/zip': 'zip',
  'application/x-zip-compressed': 'zip',
  'audio/mpeg': 'mp3',
  'audio/mp3': 'mp3',
  'audio/wav': 'wav',
  'audio/x-wav': 'wav',
  'audio/ogg': 'ogg',
  'audio/mp4': 'm4a',
  'audio/x-m4a': 'm4a',
  'audio/webm': 'webm',
  'video/webm': 'webm',
  'video/mp4': 'mp4',
};

const EXT_TO_MIME = {
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  webp: 'image/webp',
  gif: 'image/gif',
  svg: 'image/svg+xml',
  pdf: 'application/pdf',
  doc: 'application/msword',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xls: 'application/vnd.ms-excel',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  ppt: 'application/vnd.ms-powerpoint',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  txt: 'text/plain',
  log: 'text/plain',
  csv: 'text/csv',
  json: 'application/json',
  xml: 'application/xml',
  zip: 'application/zip',
  mp3: 'audio/mpeg',
  wav: 'audio/wav',
  ogg: 'audio/ogg',
  m4a: 'audio/mp4',
  webm: 'video/webm',
  mp4: 'video/mp4',
};

const BLOCKED_EXT = new Set(['html', 'htm', 'xhtml', 'js', 'mjs', 'cjs', 'exe', 'dll', 'bat', 'cmd', 'ps1', 'sh', 'php', 'asp', 'aspx', 'jsp']);

const MAX_BYTES = 15 * 1024 * 1024; // 15 MB

function sanitizeSegment(raw, fallback = 'misc') {
  const clean = String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 32);
  return clean || fallback;
}

function getSafeExtension(fileName) {
  const leaf = String(fileName || '').split(/[\\/]/).pop() || '';
  const dot = leaf.lastIndexOf('.');
  if (dot <= 0 || dot >= leaf.length - 1) return '';
  return leaf.slice(dot + 1).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 10);
}

function resolveFileContentType(rawType, fileName) {
  const ext = getSafeExtension(fileName);
  if (ext && BLOCKED_EXT.has(ext)) {
    return { ok: false, error: `Không cho phép tải lên định dạng thực thi/HTML (.${ext}).` };
  }
  const normalized = String(rawType || '').split(';')[0].trim().toLowerCase();
  if (normalized && ALLOWED_MIME.has(normalized)) {
    return { ok: true, contentType: normalized, ext: MIME_EXT[normalized] || ext || 'bin' };
  }
  if (ext && EXT_TO_MIME[ext]) {
    const inferred = EXT_TO_MIME[ext];
    return { ok: true, contentType: inferred, ext };
  }
  return {
    ok: false,
    error: `Định dạng tệp không được hỗ trợ (${normalized || ext || 'unknown'}). Hỗ trợ ảnh, PDF, Office, Audio, Video, CSV, JSON, ZIP.`,
  };
}

function buildContentDisposition(fileName) {
  const raw = String(fileName || 'download.bin').split(/[\\/]/).pop() || 'download.bin';
  const ascii = raw.replace(/[^\x20-\x7E]/g, '_').replace(/["\\]/g, '_').slice(0, 120) || 'download.bin';
  const encoded = encodeURIComponent(raw.slice(0, 150));
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`;
}

function decodeBase64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function parseDataUrl(dataUrl, fileName = '') {
  if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:')) {
    return { ok: false, error: 'Định dạng dataUrl không hợp lệ.' };
  }
  const commaIdx = dataUrl.indexOf(',');
  if (commaIdx < 0) return { ok: false, error: 'Thiếu dữ liệu base64.' };
  const meta = dataUrl.slice(5, commaIdx);
  const payload = dataUrl.slice(commaIdx + 1).trim();
  const isBase64 = /;base64$/i.test(meta);
  const rawType = meta.replace(/;base64$/i, '').split(';')[0].trim().toLowerCase();

  const resolved = resolveFileContentType(rawType, fileName);
  if (!resolved.ok) return resolved;

  if (!isBase64) {
    return { ok: false, error: 'Chỉ hỗ trợ dữ liệu mã hóa Base64.' };
  }
  let bytes;
  try {
    bytes = decodeBase64ToBytes(payload);
  } catch {
    return { ok: false, error: 'Dữ liệu Base64 bị lỗi.' };
  }
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_BYTES) {
    return { ok: false, error: 'Kích thước tệp phải từ 1 byte đến tối đa 15MB.' };
  }
  return { ok: true, contentType: resolved.contentType, ext: resolved.ext, bytes };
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

  if (url.pathname === '/edge/media/status' && (request.method === 'GET' || request.method === 'HEAD')) {
    return jsonResp({
      ok: true,
      configured: Boolean(env?.MEDIA_BUCKET),
      bucket: 'vinacore-media',
      storage: 'cloudflare-r2',
      maxBytes: MAX_BYTES,
      supportsMultipart: true,
    }, 200);
  }

  if (!env?.MEDIA_BUCKET) {
    return jsonResp({
      error: 'R2_NOT_CONFIGURED',
      message: 'Cloudflare R2 bucket (MEDIA_BUCKET) chưa được gắn trong wrangler.toml. Hệ thống sẽ tự động dùng DB fallback.',
    }, 503);
  }

  // POST /edge/media/upload (supports BOTH multipart/form-data AND JSON base64 dataUrl)
  if (url.pathname === '/edge/media/upload' && request.method === 'POST') {
    if (!isAuthorizedWrite(request, env, isAllowedOrigin)) {
      return jsonResp({ error: 'FORBIDDEN', message: 'Nguồn gốc hoặc khóa tải tệp không hợp lệ.' }, 403);
    }

    const reqCt = (request.headers.get('Content-Type') || '').toLowerCase();
    let ownerType = 'media';
    let ownerId = 'shared';
    let fileName = '';
    let contentType = '';
    let ext = 'bin';
    let bytes = null;

    if (reqCt.includes('multipart/form-data')) {
      let formData;
      try {
        formData = await request.formData();
      } catch {
        return jsonResp({ error: 'INVALID_MULTIPART', message: 'Dữ liệu multipart/form-data không hợp lệ.' }, 400);
      }
      const uploaded = formData.get('file');
      if (!uploaded || typeof uploaded === 'string' || typeof uploaded.arrayBuffer !== 'function') {
        return jsonResp({ error: 'MISSING_FILE', message: 'Thiếu trường file trong multipart/form-data.' }, 400);
      }
      ownerType = sanitizeSegment(formData.get('ownerType') || formData.get('app'), 'files');
      ownerId = sanitizeSegment(formData.get('ownerId'), 'shared');
      fileName = String(formData.get('fileName') || uploaded.name || 'file.bin').slice(0, 160);
      const resolved = resolveFileContentType(uploaded.type, fileName);
      if (!resolved.ok) {
        return jsonResp({ error: 'INVALID_FILE_TYPE', message: resolved.error }, 400);
      }
      const buf = await uploaded.arrayBuffer();
      bytes = new Uint8Array(buf);
      if (bytes.byteLength === 0 || bytes.byteLength > MAX_BYTES) {
        return jsonResp({ error: 'INVALID_FILE_SIZE', message: 'Kích thước tệp phải từ 1 byte đến tối đa 15MB.' }, 400);
      }
      contentType = resolved.contentType;
      ext = resolved.ext;
    } else {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResp({ error: 'INVALID_JSON', message: 'Payload JSON không hợp lệ.' }, 400);
      }
      fileName = String(body?.fileName || '').slice(0, 160);
      const parsed = parseDataUrl(body?.dataUrl, fileName);
      if (!parsed.ok) {
        return jsonResp({ error: 'INVALID_IMAGE', message: parsed.error }, 400);
      }
      ownerType = sanitizeSegment(body?.ownerType, 'media');
      ownerId = sanitizeSegment(body?.ownerId, 'shared');
      contentType = parsed.contentType;
      ext = parsed.ext;
      bytes = parsed.bytes;
    }

    const writeBudget = await consumeR2WriteBudget(env, ctx, bytes.byteLength);
    if (!writeBudget.allowed) {
      return buildFreeTierStoppedResponse(writeBudget, request, env, applyCorsAndSecurity);
    }

    const rand = (globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`).replace(/-/g, '').slice(0, 16);
    const key = `${ownerType}/${ownerId}-${rand}.${ext}`;

    await env.MEDIA_BUCKET.put(key, bytes, {
      httpMetadata: { contentType },
      customMetadata: {
        ownerType,
        ownerId,
        fileName: fileName || `${ownerId}-${rand}.${ext}`,
        uploadedAtUtc: new Date().toISOString(),
      },
    });

    const publicBase = (env?.MEDIA_PUBLIC_BASE_URL || url.origin).replace(/\/+$/, '');
    const publicUrl = `${publicBase}/edge/media/${key}`;

    return jsonResp({
      ok: true,
      id: key,
      key,
      fileName: fileName || `${ownerId}-${rand}.${ext}`,
      url: publicUrl,
      downloadUrl: `${publicUrl}?download=1`,
      contentType,
      size: bytes.byteLength,
      storage: 'cloudflare-r2',
    }, 200);
  }

  // Extract key from /edge/media/{key}
  const key = decodeURIComponent(url.pathname.slice('/edge/media/'.length)).replace(/^\/+/, '');
  if (!key || key.includes('..') || key.length > 240) {
    return jsonResp({ error: 'INVALID_KEY', message: 'Khóa tệp không hợp lệ.' }, 400);
  }

  // GET /edge/media/{key} (inline preview or ?download=1 attachment)
  if (request.method === 'GET' || request.method === 'HEAD') {
    const wantDownload = url.searchParams.get('download') === '1' || url.searchParams.get('download') === 'true';
    const overrideName = (url.searchParams.get('name') || '').trim();
    const cacheKey = new Request(`${url.origin}/edge/media/${key}`, { method: 'GET' });

    if (edgeCache && request.method === 'GET' && !wantDownload) {
      const cached = await edgeCache.match(cacheKey);
      if (cached) {
        const hitH = new Headers(cached.headers);
        applyCorsAndSecurity(hitH, request, env);
        hitH.set('X-Edge-Cache', 'HIT');
        hitH.set('X-Media-Storage', 'cloudflare-r2');
        return new Response(cached.body, { status: cached.status, headers: hitH });
      }
    }

    const readBudget = await consumeR2ReadBudget(env, ctx);
    if (!readBudget.allowed) {
      return buildFreeTierStoppedResponse(readBudget, request, env, applyCorsAndSecurity);
    }

    const obj = await env.MEDIA_BUCKET.get(key);
    if (!obj) {
      return jsonResp({ error: 'NOT_FOUND', message: 'Không tìm thấy tệp trên Cloudflare R2.' }, 404);
    }

    const ct = obj.httpMetadata?.contentType || 'application/octet-stream';
    const storedName = overrideName || obj.customMetadata?.fileName || key.split('/').pop() || 'file.bin';
    const headers = new Headers({
      'Content-Type': ct,
      'Cache-Control': 'public, max-age=31536000, immutable',
      'X-Content-Type-Options': 'nosniff',
      'X-Media-Storage': 'cloudflare-r2',
      'X-Edge-Cache': 'MISS',
    });
    if (ct === 'image/svg+xml' || ct === 'application/xml' || ct === 'text/xml') {
      headers.set('Content-Security-Policy', "sandbox; default-src 'none'; style-src 'unsafe-inline'");
    }
    if (wantDownload) {
      headers.set('Content-Disposition', buildContentDisposition(storedName));
    }
    if (obj.httpEtag) headers.set('ETag', obj.httpEtag);

    const bytes = await obj.arrayBuffer();
    if (edgeCache && request.method === 'GET' && !wantDownload && ctx?.waitUntil) {
      const cacheHeaders = new Headers(headers);
      ctx.waitUntil(edgeCache.put(cacheKey, new Response(bytes, { status: 200, headers: cacheHeaders })));
    }

    applyCorsAndSecurity(headers, request, env);
    return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
  }

  // DELETE /edge/media/{key}
  if (request.method === 'DELETE') {
    if (!isAuthorizedWrite(request, env, isAllowedOrigin)) {
      return jsonResp({ error: 'FORBIDDEN', message: 'Không có quyền xóa tệp.' }, 403);
    }
    const existingHead = typeof env.MEDIA_BUCKET.head === 'function'
      ? await env.MEDIA_BUCKET.head(key).catch(() => null)
      : null;
    await env.MEDIA_BUCKET.delete(key);
    if (existingHead?.size) recordR2DeleteBytes(existingHead.size);
    if (edgeCache?.delete && ctx?.waitUntil) {
      ctx.waitUntil(edgeCache.delete(new Request(`${url.origin}/edge/media/${key}`, { method: 'GET' })));
    }
    const h = new Headers({ 'Cache-Control': 'no-store' });
    applyCorsAndSecurity(h, request, env);
    return new Response(null, { status: 204, headers: h });
  }

  return jsonResp({ error: 'METHOD_NOT_ALLOWED' }, 405);
}
