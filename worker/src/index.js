/**
 * VinaCore Cloud — Cloudflare Edge Gateway & 4-Account 24/7 Keep-Warm Worker
 *
 * Layer 2 of the $0/month Cloudflare Edge Deployment Kit:
 *   - 4-Account Safe Keep-Warm Cron (every 10m -> 720h/mo < 750h free quota per account)
 *   - Live Status Endpoint: GET /edge/status (30s edge-cached JSON)
 *   - Edge Key-K Handshake & AEAD AES-256-GCM Envelope: POST /edge/handshake + /api/*
 *   - Reverse Proxy for 39 VinaCore microservices (/sso/*, /dms/*, /cskh/*, ...)
 *   - Transparent WebSocket pass-through for SignalR / WebRTC (/cskh/hubs/*)
 *   - Stale-While-Revalidate Edge Cache for safe public GETs (never caches Authorization/Cookie)
 *   - Branded VinaCore Cloud auto-retry HTML splash on 502/503/504 or >6s cold wake
 */

import {
  createEdgeHandshake,
  encryptEdgeJsonResponse,
  verifyAndDecryptEdgeRequest,
} from './edgeCrypto.js';
import { handleEdgeMediaRequest } from './r2Media.js';
import { handleEdgeEmailRequest } from './emailRelay.js';
import { handleEdgeSsoRequest } from './ssoBroker.js';
import {
  buildFreeTierStoppedResponse,
  consumeWorkerRequestBudget,
  consumeWorkersAiBudget,
  getQuotaGuardSnapshot,
} from './freeTierGuard.js';

export const DEFAULT_KEEP_WARM_KEYS = [];

export const APP_REGISTRY = [
  // 4 Default 24/7 Keep-Warm Flagships (1 app per Render account)
  { key: 'dms', name: 'MiniDMS', prefix: '/dms', origin: 'https://minidms-tk.onrender.com', healthPath: '/healthz', account: 'acc-1' },
  { key: 'sso', name: 'MiniSSO', prefix: '/sso', origin: 'https://minisso-pw2f.onrender.com', healthPath: '/healthz', account: 'acc-5', vercelOffloaded: true },
  { key: 'macro', name: 'MacroFlowAtlas', prefix: '/macro', origin: 'https://macroflowatlas.onrender.com', healthPath: '/api/v1/health', account: 'acc-3' },
  { key: 'contract', name: 'MiniContract', prefix: '/contract', origin: 'https://minicontract-512u.onrender.com', healthPath: '/healthz', account: 'acc-4' },

  // Remaining Live Services (balanced + Vercel-offloaded hot layers noted)
  { key: 'cskh', name: 'MiniCSKH', prefix: '/cskh', origin: 'https://minicskh-2afa.onrender.com', healthPath: '/healthz', account: 'acc-3' },
  { key: 'loyalty', name: 'MiniLoyalty', prefix: '/loyalty', origin: 'https://miniloyalty-28im.onrender.com', healthPath: '/healthz', account: 'acc-3' },
  { key: 'pay', name: 'MiniPay', prefix: '/pay', origin: 'https://minipay-yvvf.onrender.com', healthPath: '/healthz', account: 'acc-4' },
  { key: 'stamp', name: 'MiniStamp', prefix: '/stamp', origin: 'https://ministamp-adcz.onrender.com', healthPath: '/healthz', account: 'acc-5' },
  { key: 'trace', name: 'MiniTrace', prefix: '/trace', origin: 'https://minitrace-pfb4.onrender.com', healthPath: '/healthz', account: 'acc-5' },
  { key: 'tvan', name: 'MiniTVAN', prefix: '/tvan', origin: 'https://minitvan.onrender.com', healthPath: '/healthz', account: 'acc-2' },
  { key: 'qinvoice', name: 'QinvoiceLite', prefix: '/qinvoice', origin: 'https://qinvoicelite.onrender.com', healthPath: '/healthz', account: 'acc-1' },
  { key: 'wms', name: 'MiniWMS', prefix: '/wms', origin: 'https://miniwms-iegk.onrender.com', healthPath: '/healthz', account: 'acc-5' },
  { key: 'service', name: 'MiniService', prefix: '/service', origin: 'https://miniservice-ev12.onrender.com', healthPath: '/healthz', account: 'acc-5' },
  { key: 'mobile', name: 'MiniMobile', prefix: '/mobile', origin: 'https://minimobile-tk.onrender.com', healthPath: '/healthz', account: 'acc-1' },
  { key: 'htc', name: 'MiniHTC', prefix: '/htc', origin: 'https://minihtc-vbx1.onrender.com', healthPath: '/healthz', account: 'acc-5' },
  { key: 'ops', name: 'PersonalOpsHub', prefix: '/ops', origin: 'https://personalopshub.onrender.com', healthPath: '/healthz', account: 'acc-3' },
  { key: 'pricing', name: 'MiniPricing', prefix: '/pricing', origin: 'https://minipricing-ktv7.onrender.com', healthPath: '/healthz', account: 'acc-4' },
  { key: 'vehicle', name: 'MiniVehicle', prefix: '/vehicle', origin: 'https://minivehicle-x8ln.onrender.com', healthPath: '/healthz', account: 'acc-4' },
  { key: 'booking', name: 'MiniBooking', prefix: '/booking', origin: 'https://minibooking-ufn2.onrender.com', healthPath: '/healthz', account: 'acc-4' },
  { key: 'sales', name: 'MiniSales', prefix: '/sales', origin: 'https://minisales-vy1f.onrender.com', healthPath: '/healthz', account: 'acc-4' },
  { key: 'parts', name: 'MiniParts', prefix: '/parts', origin: 'https://miniparts-yzv3.onrender.com', healthPath: '/healthz', account: 'acc-5' },
  { key: 'rbac', name: 'MiniRBAC', prefix: '/rbac', origin: 'https://minirbac-0tip.onrender.com', healthPath: '/healthz', account: 'vercel', vercelOffloaded: true },
  { key: 'hr', name: 'MiniHR', prefix: '/hr', origin: 'https://minihr-yukw.onrender.com', healthPath: '/healthz', account: 'acc-3' },
  { key: 'geo', name: 'MiniGeo', prefix: '/geo', origin: 'https://minigeo.onrender.com', healthPath: '/healthz', account: 'acc-2' },
  { key: 'form', name: 'MiniForm', prefix: '/form', origin: 'https://miniform-kq7n.onrender.com', healthPath: '/healthz', account: 'acc-3' },
  { key: 'origin', name: 'MiniOrigin', prefix: '/origin', origin: 'https://miniorigin-huug.onrender.com', healthPath: '/healthz', account: 'acc-3' },
  { key: 'sign', name: 'MiniSign', prefix: '/sign', origin: 'https://minisign.onrender.com', healthPath: '/healthz', account: 'acc-2' },
  { key: 'promo', name: 'MiniPromo', prefix: '/promo', origin: 'https://minipromo.onrender.com', healthPath: '/healthz', account: 'acc-2' },
  { key: 'notify', name: 'MiniNotify', prefix: '/notify', origin: 'https://mininotify-take.onrender.com', healthPath: '/healthz', account: 'vercel', vercelOffloaded: true },
  { key: 'reconcile', name: 'MiniReconcile', prefix: '/reconcile', origin: 'https://minireconcile-tw1x.onrender.com', healthPath: '/healthz', account: 'acc-3' },
  { key: 'insurance', name: 'MiniInsurance', prefix: '/insurance', origin: 'https://miniinsurance-n1vy.onrender.com', healthPath: '/healthz', account: 'acc-4' },
  { key: 'pim', name: 'MiniPIM', prefix: '/pim', origin: 'https://minipim-26na.onrender.com', healthPath: '/healthz', account: 'acc-5' },
  { key: 'gate', name: 'MiniGate', prefix: '/gate', origin: 'https://minigate-iskv.onrender.com', healthPath: '/healthz', account: 'acc-3' },
  { key: 'accounting', name: 'MiniAccounting', prefix: '/accounting', origin: 'https://miniaccounting-ezw7.onrender.com', healthPath: '/healthz', account: 'acc-2' },
  { key: 'showroom', name: 'MiniShowroom', prefix: '/showroom', origin: 'https://minishowroom-b4f4.onrender.com', healthPath: '/healthz', account: 'acc-4' },
  { key: 'dropship', name: 'DropshipOpsVN', prefix: '/dropship', origin: 'https://dropshipopsvn.onrender.com', healthPath: '/healthz', account: 'acc-3', publicIsolated: true },
  { key: 'veloca', name: 'MiniVeloca', prefix: '/veloca', origin: 'https://miniveloca-yyff.onrender.com', healthPath: '/healthz', account: 'acc-2' },
  { key: 'hcc', name: 'MiniHCC', prefix: '/hcc', origin: 'https://minihcc-uwy3.onrender.com', healthPath: '/healthz', account: 'acc-2' },
  { key: 'devhub', name: 'MiniDevHub', prefix: '/devhub', origin: 'https://minidevhub-pxrc.onrender.com', healthPath: '/healthz', account: 'vercel', vercelOffloaded: true },
  { key: 'copilothub', name: 'MiniCopilotHub', prefix: '/copilothub', origin: 'https://minicopilothub.onrender.com', healthPath: '/healthz', account: 'vercel', vercelOffloaded: true },
];

export const APP_BY_KEY = Object.fromEntries(APP_REGISTRY.map(app => [app.key, app]));

const HOP_BY_HOP_HEADERS = [
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
];

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function getOrigin(app, env) {
  const envVarName = `${app.key.toUpperCase()}_ORIGIN`;
  const override = env && typeof env[envVarName] === 'string' ? env[envVarName].trim() : '';
  return (override || app.origin).replace(/\/+$/, '');
}

export function getKeepWarmConfig(env) {
  const raw = env?.KEEP_WARM_KEYS ?? DEFAULT_KEEP_WARM_KEYS.join(',');
  const parsedKeys = String(raw)
    .split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean);

  const uniqueKeys = [];
  const warnings = [];
  const unknownKeys = [];

  for (const key of parsedKeys) {
    if (!APP_BY_KEY[key]) {
      unknownKeys.push(key);
      continue;
    }
    if (!uniqueKeys.includes(key)) {
      uniqueKeys.push(key);
    }
  }

  if (unknownKeys.length > 0) {
    warnings.push(`Unknown KEEP_WARM_KEYS ignored: ${unknownKeys.join(', ')}`);
  }

  let accountOverrides = {};
  if (env?.KEEP_WARM_ACCOUNT_MAP) {
    try {
      accountOverrides = JSON.parse(env.KEEP_WARM_ACCOUNT_MAP);
    } catch {
      warnings.push('Invalid KEEP_WARM_ACCOUNT_MAP JSON ignored.');
    }
  }

  const byAccount = new Map();
  for (const key of uniqueKeys) {
    const app = APP_BY_KEY[key];
    const acct = accountOverrides[key] || app.account;
    if (!byAccount.has(acct)) byAccount.set(acct, []);
    byAccount.get(acct).push(key);
  }

  for (const [acct, appsOnAcct] of byAccount.entries()) {
    if (appsOnAcct.length > 1) {
      warnings.push(
        `Account ${acct} has ${appsOnAcct.length} keep-warm apps (${appsOnAcct.join(', ')}). Exceeds 1-app-per-account 750h/mo safe quota!`
      );
    }
  }

  if (uniqueKeys.length > 5) {
    warnings.push(
      `${uniqueKeys.length} keep-warm apps configured across 5 free accounts; maximum 5 recommended to stay under 750h/mo per account.`
    );
  }

  return {
    keys: uniqueKeys,
    apps: uniqueKeys.map(k => APP_BY_KEY[k]),
    quotaSafe: warnings.length === 0 && uniqueKeys.length <= 5,
    warnings,
  };
}

export const DEFAULT_ALLOWED_ORIGINS = new Set([
  ...APP_REGISTRY.map(app => {
    try {
      return new URL(app.origin).origin.toLowerCase();
    } catch {
      return app.origin.toLowerCase();
    }
  }),
  'https://vinacore-portal.pages.dev',
]);

function hasOriginOverrides(env) {
  if (!env) return false;
  if (env.PAGES_ORIGIN || env.ALLOWED_ORIGINS) return true;
  for (const key in env) {
    if (key.endsWith('_ORIGIN') && env[key]) return true;
  }
  return false;
}

function parseAllowedOrigins(env) {
  if (!hasOriginOverrides(env)) return DEFAULT_ALLOWED_ORIGINS;
  const allowed = new Set(DEFAULT_ALLOWED_ORIGINS);
  if (env?.PAGES_ORIGIN) {
    try {
      allowed.add(new URL(String(env.PAGES_ORIGIN).trim()).origin.toLowerCase());
    } catch {}
  }
  for (const app of APP_REGISTRY) {
    const origin = getOrigin(app, env);
    try {
      allowed.add(new URL(origin).origin.toLowerCase());
    } catch {}
  }
  if (env?.ALLOWED_ORIGINS) {
    for (const raw of String(env.ALLOWED_ORIGINS).split(',')) {
      const entry = raw.trim().toLowerCase();
      if (!entry) continue;
      if (entry.startsWith('http://') || entry.startsWith('https://')) {
        try {
          allowed.add(new URL(entry).origin.toLowerCase());
        } catch {}
      } else {
        allowed.add(entry);
      }
    }
  }
  return allowed;
}

export function isAllowedOrigin(origin, env) {
  if (!origin) return false;
  try {
    const u = new URL(origin);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
    const h = u.hostname.toLowerCase();
    if (h === 'localhost' || h === '127.0.0.1') return true;
    const allowed = parseAllowedOrigins(env);
    return allowed.has(u.origin.toLowerCase()) || allowed.has(h);
  } catch {
    return false;
  }
}

export function applyCorsAndSecurity(headers, request, env) {
  const origin = request.headers.get('Origin');
  if (origin && isAllowedOrigin(origin, env)) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Access-Control-Allow-Credentials', 'true');
    headers.append('Vary', 'Origin');
  } else {
    headers.delete('Access-Control-Allow-Origin');
    headers.delete('Access-Control-Allow-Credentials');
  }
  headers.set('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  headers.set(
    'Access-Control-Allow-Headers',
    'Content-Type, Authorization, X-Api-Key, X-Tenant-Id, X-Correlation-Id, X-Requested-With, X-Vina-Payload-Enc, X-Vina-Sid, X-Vina-Epoch, X-Vina-Sig, X-Vina-Nonce'
  );
  headers.set('Access-Control-Expose-Headers', 'X-Vina-Payload-Enc, X-Edge-Cache, X-Upstream-Service');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'SAMEORIGIN');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
}

export function resolveRoute(pathname, env) {
  if (pathname === '/' || pathname === '') {
    const pagesOrigin = (env?.PAGES_ORIGIN || '').trim().replace(/\/+$/, '');
    if (pagesOrigin) {
      return { app: { key: 'pages', name: 'VinaCore Portal', prefix: '', healthPath: '/' }, origin: pagesOrigin, upstreamPath: '/index.html', stripPrefix: '' };
    }
    const sso = APP_BY_KEY.sso;
    return { app: sso, origin: getOrigin(sso, env), upstreamPath: '/customer', stripPrefix: '' };
  }

  if (pathname === '/customer' || pathname === '/customer.html' || pathname === '/portal' || pathname === '/portal.html') {
    const pagesOrigin = (env?.PAGES_ORIGIN || '').trim().replace(/\/+$/, '');
    if (pagesOrigin) {
      const mapped = pathname === '/customer' || pathname === '/customer.html' ? '/index.html' : '/portal.html';
      return { app: { key: 'pages', name: 'VinaCore Portal', prefix: '', healthPath: '/' }, origin: pagesOrigin, upstreamPath: mapped, stripPrefix: '' };
    }
    const sso = APP_BY_KEY.sso;
    return { app: sso, origin: getOrigin(sso, env), upstreamPath: pathname, stripPrefix: '' };
  }

  for (const app of APP_REGISTRY) {
    if (pathname === app.prefix || pathname.startsWith(app.prefix + '/')) {
      const rest = pathname.slice(app.prefix.length) || '/';
      const stripped = rest.replace(/^\/+/, '');
      if (stripped.startsWith('\\')) {
        return {
          app,
          origin: getOrigin(app, env),
          upstreamPath: rest,
          stripPrefix: app.prefix,
          invalidPath: true,
        };
      }
      const upstreamPath = '/' + stripped;
      return {
        app,
        origin: getOrigin(app, env),
        upstreamPath,
        stripPrefix: app.prefix,
      };
    }
  }

  return null;
}

export function isPublicEdgeCacheable(request, upstreamPath) {
  if (request.method !== 'GET') return false;
  // Strictly never cache authenticated or API-key requests to prevent cross-tenant/user leaks
  if (
    request.headers.has('Authorization') ||
    request.headers.has('Cookie') ||
    request.headers.has('X-Api-Key') ||
    request.headers.has('X-Vina-Payload-Enc')
  ) {
    return false;
  }

  const url = new URL(request.url);
  if (url.searchParams.has('nocache') || url.searchParams.has('fresh')) return false;

  return (
    /^\/api\/v1\/(mst-[a-z0-9\-/]+|geo\/[a-z0-9\-/]+|public\/[a-z0-9\-/]+|catalog\/[a-z0-9\-/]+|health)$/i.test(upstreamPath) ||
    upstreamPath === '/healthz' ||
    upstreamPath === '/.well-known/openid-configuration' ||
    upstreamPath === '/.well-known/jwks.json' ||
    /\.(css|js|mjs|svg|png|jpg|jpeg|webp|woff2?|ico)$/i.test(upstreamPath)
  );
}

export function buildEdgeCacheKey(request, targetUrl) {
  const tenant = request.headers.get('X-Tenant-Id') || 'public';
  const cacheUrl = new URL(targetUrl.toString());
  cacheUrl.searchParams.set('__cf_tenant', tenant);
  return new Request(cacheUrl.toString(), { method: 'GET' });
}

export function stripUnsafeForwardHeaders(headers, isWebSocket = false) {
  const clean = new Headers(headers);
  clean.delete('cf-connecting-ip');
  clean.delete('cf-ipcountry');
  clean.delete('cf-ray');
  clean.delete('cf-visitor');
  clean.delete('x-vina-edge-verified');
  clean.delete('x-vina-payload-enc');
  clean.delete('x-vina-sig');
  clean.delete('x-vina-nonce');
  clean.delete('x-vina-sid');
  clean.delete('x-vina-epoch');
  for (const h of HOP_BY_HOP_HEADERS) {
    if (isWebSocket && (h === 'connection' || h === 'upgrade')) continue;
    clean.delete(h);
  }
  return clean;
}

export function sanitizeRedirectLocation(location, match, requestOrigin) {
  if (!location) return null;
  const loc = String(location).trim();
  if (!loc || /[\r\n]/.test(loc)) return null;

  if (loc.startsWith('/')) {
    if (/^\/[\/\\]/.test(loc)) return null;
    try {
      const reqUrl = new URL(requestOrigin);
      const rawResolved = new URL(loc, reqUrl.origin);
      if (rawResolved.origin !== reqUrl.origin) return null;
      const candidate = match.stripPrefix ? `${match.stripPrefix}${loc}` : loc;
      const resolved = new URL(candidate, reqUrl.origin);
      if (resolved.origin !== reqUrl.origin) return null;
      return candidate;
    } catch {
      return null;
    }
  }

  try {
    const parsed = new URL(loc);
    const reqUrl = new URL(requestOrigin);
    const matchOrigin = new URL(match.origin).origin;
    if (parsed.origin === matchOrigin) {
      const path = parsed.pathname + parsed.search + parsed.hash;
      const candidate = match.stripPrefix ? `${match.stripPrefix}${path}` : path;
      const resolved = new URL(candidate, reqUrl.origin);
      if (resolved.origin !== reqUrl.origin) return null;
      return candidate;
    }
    if (parsed.origin === reqUrl.origin) {
      return loc;
    }
    return null;
  } catch {
    return null;
  }
}

export function isHtmlNavigation(request, upstreamPath) {
  if (request.method !== 'GET') return false;
  if (/^\/(api|hubs)\b/i.test(upstreamPath)) return false;
  const accept = (request.headers.get('Accept') || '').toLowerCase();
  return accept.includes('text/html') || accept === '*/*' || accept === '';
}

export function renderWakeSplashHtml({ appName, prefix, healthPath, targetPath, reason }) {
  const safeName = escapeHtml(appName || 'VinaCore Service');
  const safeHealthEndpoint = escapeHtml(`${prefix || ''}${healthPath || '/healthz'}`);
  const safeTargetPath = escapeHtml(targetPath || `${prefix || '/'}`);
  const safeReason = escapeHtml(reason || 'Dịch vụ đang được khởi động lại');

  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="refresh" content="5" />
  <title>VinaCore Cloud — Đang khởi động ${safeName}</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px;
      font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
      background: radial-gradient(circle at top, #0f2942 0%, #0b1324 65%); color: #f8fafc;
    }
    .panel {
      width: min(480px, 100%); background: rgba(30, 41, 59, 0.92);
      border: 1px solid rgba(148, 163, 184, 0.25); border-radius: 18px;
      padding: 28px 24px; text-align: center; box-shadow: 0 24px 60px rgba(0,0,0,0.45);
    }
    .logo {
      width: 48px; height: 48px; margin: 0 auto 14px; border-radius: 14px;
      background: linear-gradient(135deg, #2563eb, #10b981);
      display: grid; place-items: center; font-weight: 800; font-size: 20px; color: #fff;
    }
    .spinner {
      width: 34px; height: 34px; margin: 16px auto; border-radius: 50%;
      border: 3px solid rgba(148, 163, 184, 0.25); border-top-color: #38bdf8;
      animation: spin 0.9s linear infinite;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    h1 { margin: 0 0 8px; font-size: 20px; font-weight: 700; }
    p { margin: 0 0 12px; font-size: 14px; color: #cbd5e1; line-height: 1.55; }
    .meta { font-size: 12px; color: #94a3b8; margin-top: 10px; }
    .btn {
      display: inline-block; margin-top: 14px; padding: 9px 16px; border-radius: 9px;
      background: #2563eb; color: #fff; text-decoration: none; font-size: 13px; font-weight: 600;
    }
  </style>
</head>
<body>
  <main class="panel">
    <div class="logo">V</div>
    <h1>VinaCore Cloud đang đánh thức ${safeName}</h1>
    <p>${safeReason}. Trang sẽ tự động chuyển vào ứng dụng ngay khi máy chủ sẵn sàng (thường mất 10–25 giây).</p>
    <div class="spinner" aria-hidden="true"></div>
    <div class="meta" id="wakeStatus">Đang kiểm tra kết nối tới ${safeHealthEndpoint}...</div>
    <a class="btn" href="${safeTargetPath}">Thử tải lại ngay</a>
  </main>
  <script>
    (function () {
      var healthUrl = ${JSON.stringify(String(`${prefix || ''}${healthPath || '/healthz'}`)).replace(/</g, '\\u003c')};
      var statusEl = document.getElementById('wakeStatus');
      var attempts = 0;
      function poll() {
        attempts++;
        fetch(healthUrl + '?t=' + Date.now(), { cache: 'no-store' })
          .then(function (res) {
            if (res.ok) {
              if (statusEl) statusEl.textContent = 'Máy chủ đã sẵn sàng! Đang mở ứng dụng...';
              window.location.reload();
            }
          })
          .catch(function () {})
          .finally(function () {
            if (attempts < 12) setTimeout(poll, 3000);
          });
      }
      setTimeout(poll, 2000);
    })();
  </script>
</body>
</html>`;
}

export async function pingKeepWarmTargets(env, fetchImpl = fetch) {
  const cfg = getKeepWarmConfig(env);
  if (cfg.warnings.length > 0) {
    for (const w of cfg.warnings) {
      console.warn('[KeepWarm][QuotaWarning]', w);
    }
  }

  const startedAll = Date.now();
  const hotApps = await Promise.all(
    cfg.apps.map(async app => {
      const origin = getOrigin(app, env);
      const target = `${origin}${app.healthPath}`;
      const started = Date.now();
      try {
        const res = await fetchImpl(target, {
          method: 'GET',
          headers: { 'User-Agent': 'vinacore-edge-keepwarm/1.0' },
          signal: AbortSignal.timeout(25000),
        });
        return {
          key: app.key,
          name: app.name,
          account: app.account,
          url: target,
          ok: res.ok,
          status: res.status,
          ms: Date.now() - started,
        };
      } catch (err) {
        return {
          key: app.key,
          name: app.name,
          account: app.account,
          url: target,
          ok: false,
          status: 0,
          ms: Date.now() - started,
          error: String(err?.message || err),
        };
      }
    })
  );

  return {
    ok: hotApps.every(x => x.ok),
    service: 'vinacore-edge-gateway',
    hotApps,
    latencyMs: Date.now() - startedAll,
    quotaSafe: cfg.quotaSafe,
    warnings: cfg.warnings,
    utc: new Date().toISOString(),
  };
}

function getEdgeCache(env) {
  if (env?.__CACHE) return env.__CACHE;
  if (typeof caches !== 'undefined' && caches?.default) return caches.default;
  return null;
}

function getFetchImpl(env) {
  return typeof env?.__FETCH === 'function' ? env.__FETCH : fetch;
}

export default {
  async fetch(request, env = {}, ctx = { waitUntil: () => {} }) {
    const url = new URL(request.url);
    const fetchImpl = getFetchImpl(env);
    const edgeCache = getEdgeCache(env);

    // 1. Instant Edge CORS Preflight
    if (request.method === 'OPTIONS') {
      const h = new Headers();
      applyCorsAndSecurity(h, request, env);
      h.set('Access-Control-Max-Age', '86400');
      return new Response(null, { status: 204, headers: h });
    }

    // 1.5 Free-Tier Quota Guard Telemetry Endpoint (always readable so admin can inspect $0 guard state)
    if (url.pathname === '/edge/quota-guard' && request.method === 'GET') {
      const snap = await getQuotaGuardSnapshot(env);
      const qh = new Headers({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      applyCorsAndSecurity(qh, request, env);
      return new Response(JSON.stringify(snap), { status: 200, headers: qh });
    }

    // 1.6 Hard Free-Tier Auto-Stop Gate — automatically stops Cloudflare service at 85% of 100k free daily requests (or CF_KILL_SWITCH=1)
    const workerBudget = await consumeWorkerRequestBudget(env, ctx);
    if (!workerBudget.allowed) {
      return buildFreeTierStoppedResponse(workerBudget, request, env, applyCorsAndSecurity);
    }

    // 2. Live Status Endpoint (30s Edge Cache)
    if (url.pathname === '/edge/status' && request.method === 'GET') {
      const statusCacheKey = new Request(`${url.origin}/edge/status`, { method: 'GET' });
      if (edgeCache && !url.searchParams.has('fresh')) {
        const cachedStatus = await edgeCache.match(statusCacheKey);
        if (cachedStatus) {
          const hitHeaders = new Headers(cachedStatus.headers);
          hitHeaders.delete('Access-Control-Allow-Origin');
          hitHeaders.delete('Access-Control-Allow-Credentials');
          applyCorsAndSecurity(hitHeaders, request, env);
          hitHeaders.set('X-Edge-Cache', 'HIT');
          return new Response(cachedStatus.body, { status: cachedStatus.status, headers: hitHeaders });
        }
      }

      const payload = await pingKeepWarmTargets(env, fetchImpl);
      payload.edgeColo = request.cf?.colo || 'local';
      const statusTtl = Number(env?.STATUS_CACHE_TTL_SEC || 30);
      const cacheHeaders = new Headers({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': `public, max-age=${statusTtl}, s-maxage=${statusTtl}`,
      });

      const cacheResponse = new Response(JSON.stringify(payload), { status: 200, headers: cacheHeaders });
      if (edgeCache && ctx?.waitUntil) {
        ctx.waitUntil(edgeCache.put(statusCacheKey, cacheResponse.clone()));
      }

      const clientHeaders = new Headers(cacheHeaders);
      clientHeaders.set('X-Edge-Cache', edgeCache ? 'MISS' : 'BYPASS');
      applyCorsAndSecurity(clientHeaders, request, env);
      return new Response(cacheResponse.body, { status: 200, headers: clientHeaders });
    }

    // 2.5 Ephemeral Key Handshake for Edge Key-K Payload Encryption (HKDF-SHA256 + HMAC-SHA256)
    if (url.pathname === '/edge/handshake' && request.method === 'POST') {
      const origin = request.headers.get('Origin');
      if (!origin || !isAllowedOrigin(origin, env)) {
        const denyHeaders = new Headers({
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        applyCorsAndSecurity(denyHeaders, request, env);
        return new Response(
          JSON.stringify({ error: 'ORIGIN_NOT_ALLOWED', message: 'Handshake origin is not allowlisted.' }),
          { status: 403, headers: denyHeaders }
        );
      }

      const handshake = await createEdgeHandshake(origin.trim(), env);
      const hHeaders = new Headers({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
      });
      applyCorsAndSecurity(hHeaders, request, env);

      if (!handshake.ok) {
        return new Response(JSON.stringify({ error: handshake.error }), {
          status: handshake.status,
          headers: hHeaders,
        });
      }

      return new Response(JSON.stringify(handshake.body), {
        status: 200,
        headers: hHeaders,
      });
    }

    // 2.6 Central VinaCore AI Gateway — Economy-First Cascade (Workers AI -> Groq Free -> CodeGPT -> Gemini)
    if (url.pathname === '/edge/ai/chat' && request.method === 'POST') {
      const aiHeaders = new Headers({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
      });
      applyCorsAndSecurity(aiHeaders, request, env);

      const sysCode = (request.headers.get('X-Vina-System') || '').trim();
      const validSystem = /^(Mini[A-Za-z0-9]{2,24}|DropshipOpsVN|PersonalOpsHub|MacroFlowAtlas|QinvoiceLite)$/.test(sysCode);
      if (!validSystem) {
        return new Response(JSON.stringify({ error: 'INVALID_SYSTEM', message: 'Missing or invalid X-Vina-System header.' }), {
          status: 403,
          headers: aiHeaders,
        });
      }

      let rawBody = '';
      try {
        rawBody = await request.text();
      } catch {
        return new Response(JSON.stringify({ error: 'INVALID_BODY' }), { status: 400, headers: aiHeaders });
      }
      if (!rawBody || rawBody.length > 65536) {
        return new Response(JSON.stringify({ error: 'PAYLOAD_TOO_LARGE' }), { status: 413, headers: aiHeaders });
      }

      let parsed;
      try {
        parsed = JSON.parse(rawBody);
      } catch {
        return new Response(JSON.stringify({ error: 'INVALID_JSON' }), { status: 400, headers: aiHeaders });
      }

      // Whitelist only standard Gemini generateContent payload fields
      const safePayload = {};
      if (parsed.systemInstruction) safePayload.systemInstruction = parsed.systemInstruction;
      if (Array.isArray(parsed.contents)) safePayload.contents = parsed.contents.slice(-12);
      if (Array.isArray(parsed.tools) && parsed.tools.length > 0) safePayload.tools = parsed.tools;
      safePayload.generationConfig = {
        temperature: typeof parsed.generationConfig?.temperature === 'number'
          ? Math.min(1.0, Math.max(0.0, parsed.generationConfig.temperature))
          : 0.35,
        maxOutputTokens: Math.min(2048, Number(parsed.generationConfig?.maxOutputTokens) || 1024),
      };

      const buildOpenAiMessages = () => {
        const msgs = [];
        const sysText = safePayload.systemInstruction?.parts?.map(p => p?.text || '').join('\n').trim();
        if (sysText) msgs.push({ role: 'system', content: sysText });
        for (const c of (safePayload.contents || [])) {
          const role = c?.role === 'model' ? 'assistant' : 'user';
          const text = (c?.parts || []).map(p => p?.text || '').join('\n').trim();
          if (text) msgs.push({ role, content: text });
        }
        return msgs;
      };

      const wrapGeminiResponse = (replyText, modelLabel) => {
        const wrapped = {
          candidates: [{ content: { role: 'model', parts: [{ text: replyText }] }, finishReason: 'STOP' }],
          modelVersion: modelLabel,
        };
        aiHeaders.set('X-Vina-Ai-Model', modelLabel);
        aiHeaders.set('X-Vina-System', sysCode);
        return new Response(JSON.stringify(wrapped), { status: 200, headers: aiHeaders });
      };

      const tryWorkersAi = async () => {
        if (!env?.AI || typeof env.AI.run !== 'function') return null;
        const aiBudget = await consumeWorkersAiBudget(env, ctx, 200);
        if (!aiBudget.allowed) return null;
        const cfMessages = buildOpenAiMessages();
        const cfModels = ['@cf/meta/llama-3.1-8b-instruct-fast', '@cf/meta/llama-3.3-70b-instruct-fp8-fast'];
        for (const cfModel of cfModels) {
          try {
            const aiRes = await env.AI.run(cfModel, {
              messages: cfMessages,
              temperature: safePayload.generationConfig.temperature,
              max_tokens: safePayload.generationConfig.maxOutputTokens,
            });
            const replyText = String(aiRes?.response || aiRes?.choices?.[0]?.message?.content || '').trim();
            if (replyText) return wrapGeminiResponse(replyText, cfModel);
          } catch {}
        }
        return null;
      };

      const tryGroq = async () => {
        const groqKey = typeof env?.GROQ_API_KEY === 'string' ? env.GROQ_API_KEY.trim() : '';
        if (!groqKey) return null;
        const groqMessages = buildOpenAiMessages();
        for (const gModel of ['qwen/qwen3.8-27b', 'openai/gpt-oss-20b', 'openai/gpt-oss-120b']) {
          try {
            const resp = await fetchImpl('https://api.groq.com/openai/v1/chat/completions', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${groqKey}` },
              body: JSON.stringify({
                model: gModel,
                messages: groqMessages,
                temperature: safePayload.generationConfig.temperature,
                max_tokens: safePayload.generationConfig.maxOutputTokens,
              }),
              signal: AbortSignal.timeout(5000),
            });
            if (!resp.ok) continue;
            const data = await resp.json();
            const replyText = String(data?.choices?.[0]?.message?.content || '').trim();
            if (replyText) return wrapGeminiResponse(replyText, `groq:${gModel}`);
          } catch {}
        }
        return null;
      };

      const tryCodeGpt = async () => {
        const cgKey = typeof env?.CODEGPT_API_KEY === 'string' ? env.CODEGPT_API_KEY.trim() : '';
        const cgAgent = typeof env?.CODEGPT_AGENT_ID === 'string' ? env.CODEGPT_AGENT_ID.trim() : '';
        if (!cgKey || !cgAgent) return null;
        try {
          const cgUrl = (typeof env?.CODEGPT_API_URL === 'string' && env.CODEGPT_API_URL.trim())
            ? env.CODEGPT_API_URL.trim()
            : 'https://api-beta.codegpt.co/api/v1/chat/completions';
          const resp = await fetchImpl(cgUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: `Bearer ${cgKey}` },
            body: JSON.stringify({
              agentId: cgAgent,
              stream: false,
              format: 'json',
              messages: buildOpenAiMessages(),
            }),
            signal: AbortSignal.timeout(12000),
          });
          if (!resp.ok) return null;
          const data = await resp.json();
          const replyText = String(data?.choices?.[0]?.message?.content || '').trim();
          if (replyText) return wrapGeminiResponse(replyText, 'codegpt-agent');
        } catch {}
        return null;
      };

      let lastStatus = 503;
      let lastReason = '';
      const tryGemini = async () => {
        const apiKey = typeof env?.GEMINI_API_KEY === 'string' ? env.GEMINI_API_KEY.trim() : '';
        if (!apiKey) return null;
        const cascade = ['gemini-3-flash-preview', 'gemini-flash-latest', 'gemini-3.1-flash-lite'];
        const safeBodyStr = JSON.stringify(safePayload);
        for (const model of cascade) {
          try {
            const upstreamUrl = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
            const upstreamResp = await fetchImpl(upstreamUrl, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: safeBodyStr,
              signal: AbortSignal.timeout(4000),
            });
            lastStatus = upstreamResp.status;
            if (upstreamResp.ok) {
              const upstreamText = await upstreamResp.text();
              aiHeaders.set('X-Vina-Ai-Model', model);
              aiHeaders.set('X-Vina-System', sysCode);
              return new Response(upstreamText, { status: 200, headers: aiHeaders });
            }
            try {
              const errJson = await upstreamResp.json();
              lastReason = String(errJson?.error?.message || '').slice(0, 140);
            } catch {}
            if (upstreamResp.status !== 429 && upstreamResp.status !== 503 && upstreamResp.status !== 504 && upstreamResp.status !== 404) {
              break;
            }
          } catch {
            lastStatus = 504;
          }
        }
        return null;
      };

      // Default: Economy-First (Groq qwen3.8-27b ~330ms -> Workers AI llama-3.3-70b -> CodeGPT -> Gemini)
      // Set AI_EDGE_MODE=gemini-first if you ever want Gemini primary again.
      const edgeMode = String(env?.AI_EDGE_MODE || 'economy-first').trim().toLowerCase();
      const order = edgeMode === 'gemini-first'
        ? [tryGemini, tryGroq, tryWorkersAi, tryCodeGpt]
        : [tryGroq, tryWorkersAi, tryCodeGpt, tryGemini];

      for (const step of order) {
        const hit = await step();
        if (hit) return hit;
      }

      return new Response(JSON.stringify({ error: 'UPSTREAM_AI_UNAVAILABLE', upstreamStatus: lastStatus, reason: lastReason, colo: request.cf?.colo || '' }), {
        status: 503,
        headers: aiHeaders,
      });
    }

    // 2.65 Central VinaCore AI Image Generator (Cloudflare Workers AI Flux-1-Schnell -> SDXL-Lightning fallback)
    if (url.pathname === '/edge/ai/image' && request.method === 'POST') {
      const imgHeaders = new Headers({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      applyCorsAndSecurity(imgHeaders, request, env);
      let body;
      try {
        body = await request.json();
      } catch {
        return new Response(JSON.stringify({ ok: false, error: 'INVALID_JSON' }), { status: 400, headers: imgHeaders });
      }
      const prompt = String(body?.prompt || '').trim().slice(0, 1200);
      if (!prompt) {
        return new Response(JSON.stringify({ ok: false, error: 'MISSING_PROMPT' }), { status: 400, headers: imgHeaders });
      }
      if (!env?.AI || typeof env.AI.run !== 'function') {
        return new Response(JSON.stringify({ ok: false, error: 'WORKERS_AI_NOT_BOUND' }), { status: 503, headers: imgHeaders });
      }
      const imgBudget = await consumeWorkersAiBudget(env, ctx, 600);
      if (!imgBudget.allowed) {
        return buildFreeTierStoppedResponse(imgBudget, request, env, applyCorsAndSecurity);
      }
      const t0 = Date.now();
      const steps = Math.min(8, Math.max(2, Number(body?.steps || body?.num_steps || 4)));

      // Primary: Flux-1-Schnell (photorealistic faces & commercial products, ~2-3s, returns { image: base64 })
      try {
        const fluxRes = await env.AI.run('@cf/black-forest-labs/flux-1-schnell', {
          prompt,
          steps,
        });
        const b64 = typeof fluxRes?.image === 'string' ? fluxRes.image.trim() : '';
        if (b64.length > 200) {
          return new Response(
            JSON.stringify({
              ok: true,
              model: '@cf/black-forest-labs/flux-1-schnell',
              mimeType: 'image/jpeg',
              dataUrl: `data:image/jpeg;base64,${b64}`,
              ms: Date.now() - t0,
            }),
            { status: 200, headers: imgHeaders }
          );
        }
      } catch (e) {
        // Fallback to SDXL-Lightning below
      }

      // Fallback: SDXL-Lightning (returns raw PNG/JPEG ReadableStream / ArrayBuffer)
      try {
        const sdRes = await env.AI.run('@cf/bytedance/stable-diffusion-xl-lightning', {
          prompt,
          num_steps: steps,
        });
        const buf = sdRes instanceof ArrayBuffer
          ? new Uint8Array(sdRes)
          : (sdRes instanceof Uint8Array ? sdRes : new Uint8Array(await new Response(sdRes).arrayBuffer()));
        if (buf.byteLength > 200) {
          let bin = '';
          const chunk = 0x8000;
          for (let i = 0; i < buf.length; i += chunk) {
            bin += String.fromCharCode.apply(null, buf.subarray(i, i + chunk));
          }
          const b64 = btoa(bin);
          const isPng = buf[0] === 0x89 && buf[1] === 0x50;
          const mime = isPng ? 'image/png' : 'image/jpeg';
          return new Response(
            JSON.stringify({
              ok: true,
              model: '@cf/bytedance/stable-diffusion-xl-lightning',
              mimeType: mime,
              dataUrl: `data:${mime};base64,${b64}`,
              ms: Date.now() - t0,
            }),
            { status: 200, headers: imgHeaders }
          );
        }
      } catch (err2) {
        return new Response(
          JSON.stringify({ ok: false, error: 'AI_IMAGE_FAILED', detail: String(err2?.message || err2), ms: Date.now() - t0 }),
          { status: 502, headers: imgHeaders }
        );
      }

      return new Response(JSON.stringify({ ok: false, error: 'EMPTY_AI_IMAGE', ms: Date.now() - t0 }), { status: 502, headers: imgHeaders });
    }

    // 2.7 Whitelisted Portal Health Probe (probes *.onrender.com from Cloudflare Edge to eliminate Render-to-Render HTTP 429)
    if (url.pathname === '/edge/portal-ping' && request.method === 'POST') {
      const pHeaders = new Headers({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      applyCorsAndSecurity(pHeaders, request, env);
      let target = '';
      try {
        const body = await request.json();
        target = String(body?.url || '').trim();
      } catch {
        return new Response(JSON.stringify({ error: 'INVALID_JSON' }), { status: 400, headers: pHeaders });
      }
      let parsedTarget;
      try {
        parsedTarget = new URL(target);
      } catch {
        return new Response(JSON.stringify({ error: 'INVALID_URL' }), { status: 400, headers: pHeaders });
      }
      const hostOk = parsedTarget.protocol === 'https:' && parsedTarget.hostname.toLowerCase().endsWith('.onrender.com');
      const pathOk = parsedTarget.pathname === '/healthz' || parsedTarget.pathname === '/api/v1/health';
      if (!hostOk || !pathOk) {
        return new Response(JSON.stringify({ error: 'TARGET_NOT_ALLOWED' }), { status: 403, headers: pHeaders });
      }

      const t0 = Date.now();
      const FAST_WAIT_MS = 6500;
      const wakeTarget = parsedTarget.toString();
      const probePromise = fetchImpl(wakeTarget, {
        method: 'GET',
        headers: { 'User-Agent': 'VinaCore-EdgeProbe/1.4' },
        signal: AbortSignal.timeout(28000),
      });

      try {
        const raced = await Promise.race([
          probePromise.then(resp => ({ kind: 'resp', resp })),
          new Promise(resolve => setTimeout(() => resolve({ kind: 'waking' }), FAST_WAIT_MS)),
        ]);
        const ms = Date.now() - t0;

        if (raced.kind === 'waking') {
          // Keep the wake-up connection alive in background via ctx.waitUntil so Render Free finishes booting
          if (ctx?.waitUntil) {
            ctx.waitUntil(
              probePromise
                .then(r => r?.body?.cancel?.())
                .catch(() => {})
            );
          }
          return new Response(
            JSON.stringify({
              ok: false,
              sleeping: true,
              waking: true,
              via: 'cloudflare-edge',
              colo: request.cf?.colo || '',
              status: 'Đang đánh thức qua Cloudflare...',
              statusCode: 0,
              ms,
            }),
            { status: 200, headers: pHeaders }
          );
        }

        const up = raced.resp;
        try { await up.body?.cancel?.(); } catch {}
        const ok = up.status >= 200 && up.status < 400;
        const sleeping = up.status === 429 || up.status === 502 || up.status === 503 || up.status === 504;
        if (sleeping && ctx?.waitUntil) {
          // Trigger one gentle background wake ping from Cloudflare Edge so sleeping container boots up
          ctx.waitUntil(
            new Promise(r => setTimeout(r, 1200))
              .then(() => fetchImpl(wakeTarget, {
                method: 'GET',
                headers: { 'User-Agent': 'VinaCore-EdgeWake/1.4' },
                signal: AbortSignal.timeout(25000),
              }))
              .then(r => r?.body?.cancel?.())
              .catch(() => {})
          );
        }
        const statusText = ok
          ? 'Healthy'
          : (sleeping ? 'Đang đánh thức qua Cloudflare...' : `HTTP ${up.status}`);
        return new Response(
          JSON.stringify({
            ok,
            sleeping,
            waking: sleeping,
            via: 'cloudflare-edge',
            colo: request.cf?.colo || '',
            status: statusText,
            statusCode: up.status,
            ms,
          }),
          { status: 200, headers: pHeaders }
        );
      } catch {
        const ms = Date.now() - t0;
        return new Response(
          JSON.stringify({
            ok: false,
            sleeping: true,
            waking: true,
            via: 'cloudflare-edge',
            colo: request.cf?.colo || '',
            status: 'Đang đánh thức qua Cloudflare...',
            statusCode: 0,
            ms,
          }),
          { status: 200, headers: pHeaders }
        );
      }
    }

    // 2.9 Cloudflare R2 Edge Media Storage (/edge/media/upload, GET/DELETE /edge/media/{key})
    if (url.pathname.startsWith('/edge/media/')) {
      return handleEdgeMediaRequest(request, url, env, ctx, {
        applyCorsAndSecurity,
        isAllowedOrigin,
        edgeCache,
      });
    }

    // 2.95 Cloudflare Edge Email Relay (/edge/email/send, /edge/email/status -> Brevo REST API v3 over HTTPS 443)
    if (url.pathname.startsWith('/edge/email/')) {
      return handleEdgeEmailRequest(request, url, env, {
        applyCorsAndSecurity,
        isAllowedOrigin,
        fetchImpl,
      });
    }

    // 2.96 Safe-Browsing-Clean Cloudflare Edge SSO Broker (/edge/sso/check, /establish, /logout, /status)
    if (url.pathname.startsWith('/edge/sso/')) {
      const registryHosts = new Set(
        APP_REGISTRY.map(a => {
          try { return new URL(getOrigin(a, env)).hostname.toLowerCase(); } catch { return ''; }
        }).filter(Boolean)
      );
      return handleEdgeSsoRequest(request, url, env, ctx, {
        fetchImpl,
        registryHosts,
      });
    }

    // 3. Prefix Route Resolution across 39 apps
    const match = resolveRoute(url.pathname, env);
    if (!match) {
      const h = new Headers({ 'Content-Type': 'application/json; charset=utf-8' });
      applyCorsAndSecurity(h, request, env);
      return new Response(
        JSON.stringify({
          error: 'Unknown gateway route',
          service: 'vinacore-edge-gateway',
          availablePrefixes: APP_REGISTRY.map(a => a.prefix),
        }),
        { status: 404, headers: h }
      );
    }

    const makeInvalidUpstreamResponse = () => {
      const h = new Headers({ 'Content-Type': 'application/json; charset=utf-8' });
      applyCorsAndSecurity(h, request, env);
      return new Response(JSON.stringify({ error: 'Invalid upstream path' }), { status: 400, headers: h });
    };

    if (match.invalidPath || /^\/[\/\\]/.test(match.upstreamPath)) {
      return makeInvalidUpstreamResponse();
    }

    let expectedOrigin;
    let targetUrl;
    try {
      expectedOrigin = new URL(match.origin).origin;
      targetUrl = new URL(match.upstreamPath + url.search, match.origin);
    } catch {
      return makeInvalidUpstreamResponse();
    }

    if (targetUrl.origin !== expectedOrigin) {
      return makeInvalidUpstreamResponse();
    }

    // 4. Transparent WebSocket pass-through (SignalR Hubs / WebRTC signaling)
    if (request.headers.get('Upgrade')?.toLowerCase() === 'websocket') {
      if (targetUrl.origin !== expectedOrigin) {
        return makeInvalidUpstreamResponse();
      }
      const wsHeaders = stripUnsafeForwardHeaders(request.headers, true);
      wsHeaders.set('X-Forwarded-Host', url.host);
      wsHeaders.set('X-Forwarded-Proto', 'https');
      wsHeaders.set('X-Forwarded-Prefix', match.stripPrefix);
      return fetchImpl(new Request(targetUrl.toString(), { method: request.method, headers: wsHeaders }));
    }

    // 5. Public GET Edge Cache (strictly skips Authorization, Cookie, or X-Api-Key)
    const cacheable = Boolean(edgeCache) && isPublicEdgeCacheable(request, match.upstreamPath);
    let cacheKey = null;
    if (cacheable) {
      cacheKey = buildEdgeCacheKey(request, targetUrl);
      const cached = await edgeCache.match(cacheKey);
      if (cached) {
        const hitHeaders = new Headers(cached.headers);
        hitHeaders.delete('Access-Control-Allow-Origin');
        hitHeaders.delete('Access-Control-Allow-Credentials');
        applyCorsAndSecurity(hitHeaders, request, env);
        hitHeaders.set('X-Edge-Cache', 'HIT');
        hitHeaders.set('X-Upstream-Service', match.origin);
        return new Response(cached.body, { status: cached.status, headers: hitHeaders });
      }
    }

    // 5.5 Edge Key-K AEAD AES-256-GCM Request Decryption & Strict Enforcement on /api/*
    const isApiRoute = match.upstreamPath === '/api' || match.upstreamPath.startsWith('/api/');
    const hasEncHeader = request.headers.has('X-Vina-Payload-Enc');
    const isExemptHealthOrEdge = match.upstreamPath === '/healthz' || url.pathname.startsWith('/edge/');

    if (isApiRoute && !isExemptHealthOrEdge && env?.REQUIRE_ENCRYPTED_PAYLOAD === '1' && !hasEncHeader) {
      const blockHeaders = new Headers({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      applyCorsAndSecurity(blockHeaders, request, env);
      return new Response(
        JSON.stringify({
          error: 'EDGE_PAYLOAD_REQUIRED',
          message: 'Encrypted Edge Key-K payload (X-Vina-Payload-Enc: v1) is required.',
        }),
        { status: 403, headers: blockHeaders }
      );
    }

    let edgeSession = null;
    if (hasEncHeader && (isApiRoute || request.headers.get('X-Vina-Payload-Enc') !== null)) {
      const decrypted = await verifyAndDecryptEdgeRequest(request, match.upstreamPath, url, env, isAllowedOrigin);
      if (!decrypted.ok) {
        const errHeaders = new Headers({
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        applyCorsAndSecurity(errHeaders, request, env);
        return new Response(JSON.stringify({ error: decrypted.error }), {
          status: decrypted.status,
          headers: errHeaders,
        });
      }
      edgeSession = decrypted;
    }

    // 6. Forward request with safe header stripping
    if (targetUrl.origin !== expectedOrigin) {
      return makeInvalidUpstreamResponse();
    }
    const fwdHeaders = stripUnsafeForwardHeaders(request.headers, false);
    fwdHeaders.set('X-Forwarded-Host', url.host);
    fwdHeaders.set('X-Forwarded-Proto', url.protocol.replace(':', ''));
    fwdHeaders.set('X-Forwarded-Prefix', match.stripPrefix);

    let forwardBody = request.method === 'GET' || request.method === 'HEAD' ? undefined : request.body;
    if (edgeSession) {
      fwdHeaders.set('X-Vina-Edge-Verified', edgeSession.edgeVerifiedHeader);
      fwdHeaders.set('X-Vina-Sid', edgeSession.sid);
      fwdHeaders.set('X-Vina-Epoch', String(edgeSession.epoch));
      if (edgeSession.decryptedBody !== undefined) {
        forwardBody = edgeSession.decryptedBody;
        fwdHeaders.delete('content-length');
        if (!fwdHeaders.has('content-type')) {
          fwdHeaders.set('content-type', 'application/json; charset=utf-8');
        }
      }
    }

    const reqInit = {
      method: request.method,
      headers: fwdHeaders,
      redirect: 'manual',
    };
    if (forwardBody !== undefined) {
      reqInit.body = forwardBody;
      reqInit.duplex = 'half';
    }
    const upstreamReq = new Request(targetUrl.toString(), reqInit);

    const keepWarmCfg = getKeepWarmConfig(env);
    const isKeepWarmApp = keepWarmCfg.keys.includes(match.app.key);
    const htmlNav = isHtmlNavigation(request, match.upstreamPath);
    const splashTimeoutMs = Number(env?.WAKE_SPLASH_TIMEOUT_MS || 6000);

    let upstreamRes;
    let wakeTimer;
    try {
      if (htmlNav && !isKeepWarmApp && splashTimeoutMs > 0) {
        const timeoutPromise = new Promise((_, reject) => {
          wakeTimer = setTimeout(() => reject(new Error('WAKE_TIMEOUT')), splashTimeoutMs);
        });
        upstreamRes = await Promise.race([fetchImpl(upstreamReq), timeoutPromise]);
      } else {
        upstreamRes = await fetchImpl(upstreamReq);
      }
    } catch (err) {
      if (htmlNav) {
        const splashHeaders = new Headers({
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Retry-After': '5',
          'X-VinaCore-Splash': 'wake-timeout',
        });
        applyCorsAndSecurity(splashHeaders, request, env);
        return new Response(
          renderWakeSplashHtml({
            appName: match.app.name,
            prefix: match.stripPrefix,
            healthPath: match.app.healthPath,
            targetPath: url.pathname,
            reason: err?.message === 'WAKE_TIMEOUT'
              ? 'Máy chủ đang thức dậy (phản hồi chậm hơn 6 giây)'
              : 'Kết nối tới máy chủ ứng dụng đang được thiết lập',
          }),
          { status: 503, headers: splashHeaders }
        );
      }

      const errHeaders = new Headers({ 'Content-Type': 'application/json; charset=utf-8' });
      applyCorsAndSecurity(errHeaders, request, env);
      return new Response(
        JSON.stringify({ error: 'Upstream unavailable', upstream: match.origin, detail: String(err?.message || err) }),
        { status: 502, headers: errHeaders }
      );
    } finally {
      if (wakeTimer) clearTimeout(wakeTimer);
    }

    // 7. Branded Auto-Wake Splash on 502/503/504 HTML navigation to non-kept-warm apps
    if (htmlNav && !isKeepWarmApp && (upstreamRes.status === 502 || upstreamRes.status === 503 || upstreamRes.status === 504)) {
      const splashHeaders = new Headers({
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Retry-After': '5',
        'X-VinaCore-Splash': `upstream-${upstreamRes.status}`,
      });
      applyCorsAndSecurity(splashHeaders, request, env);
      return new Response(
        renderWakeSplashHtml({
          appName: match.app.name,
          prefix: match.stripPrefix,
          healthPath: match.app.healthPath,
          targetPath: url.pathname,
          reason: `Máy chủ phản hồi tạm thời (${upstreamRes.status}) trong lúc khởi động`,
        }),
        { status: 503, headers: splashHeaders }
      );
    }

    // 8. Rewrite safe Location headers (block open redirects)
    const resHeaders = new Headers(upstreamRes.headers);
    const rawLoc = resHeaders.get('Location');
    if (rawLoc) {
      const safeLoc = sanitizeRedirectLocation(rawLoc, match, url.origin);
      if (safeLoc) resHeaders.set('Location', safeLoc);
      else resHeaders.delete('Location');
    }

    // 8.5 AEAD AES-256-GCM Encrypt JSON Response back to Browser when Edge Key-K envelope was used
    if (edgeSession) {
      const encResp = await encryptEdgeJsonResponse(upstreamRes, edgeSession);
      applyCorsAndSecurity(resHeaders, request, env);
      resHeaders.set('X-Upstream-Service', match.origin);
      resHeaders.set('X-Edge-Cache', 'BYPASS');
      resHeaders.set('Cache-Control', 'no-store');
      if (encResp.encrypted) {
        resHeaders.delete('content-length');
        resHeaders.set('Content-Type', 'application/json; charset=utf-8');
        resHeaders.set('X-Vina-Payload-Enc', 'v1');
        return new Response(encResp.bodyJson, { status: upstreamRes.status, headers: resHeaders });
      }
      return new Response(encResp.rawBytes, { status: upstreamRes.status, headers: resHeaders });
    }

    // 9. Store safe public GET in Edge Cache BEFORE applying per-request CORS headers
    const upstreamCacheControl = (upstreamRes.headers.get('Cache-Control') || '').toLowerCase();
    const hasPrivateOrNoCache = /\b(private|no-store|no-cache)\b/.test(upstreamCacheControl);
    const hasSetCookie = upstreamRes.headers.has('Set-Cookie') || resHeaders.has('Set-Cookie');
    const shouldStoreInCache = cacheable && cacheKey && upstreamRes.status === 200 && !hasSetCookie && !hasPrivateOrNoCache;

    if (shouldStoreInCache) {
      const ttl = Number(env?.EDGE_CACHE_TTL_SEC || 120);
      const swr = Number(env?.EDGE_CACHE_SWR_SEC || 600);
      const cacheHeaders = new Headers(resHeaders);
      cacheHeaders.delete('Access-Control-Allow-Origin');
      cacheHeaders.delete('Access-Control-Allow-Credentials');
      cacheHeaders.delete('Access-Control-Allow-Methods');
      cacheHeaders.delete('Access-Control-Allow-Headers');
      cacheHeaders.set('Cache-Control', `public, max-age=${ttl}, stale-while-revalidate=${swr}`);

      const responseToCache = new Response(upstreamRes.body, { status: upstreamRes.status, headers: cacheHeaders });
      if (ctx?.waitUntil) {
        ctx.waitUntil(edgeCache.put(cacheKey, responseToCache.clone()));
      }

      const clientHeaders = new Headers(cacheHeaders);
      applyCorsAndSecurity(clientHeaders, request, env);
      clientHeaders.set('X-Upstream-Service', match.origin);
      clientHeaders.set('X-Edge-Cache', 'MISS');
      return new Response(responseToCache.body, { status: responseToCache.status, headers: clientHeaders });
    }

    applyCorsAndSecurity(resHeaders, request, env);
    resHeaders.set('X-Upstream-Service', match.origin);
    resHeaders.set('X-Edge-Cache', 'BYPASS');
    return new Response(upstreamRes.body, { status: upstreamRes.status, headers: resHeaders });
  },

  /**
   * 4-Account Safe Keep-Warm Cron (every 10 minutes).
   * Pings 1 flagship app per free account (720h/mo < 750h limit) without throwing on partial failure.
   */
  async scheduled(event, env = {}, ctx = { waitUntil: () => {} }) {
    const cfg = getKeepWarmConfig(env);
    if (!cfg.keys.length) {
      return { ok: true, disabled: true, hotApps: [], warnings: [], utc: new Date().toISOString() };
    }
    const fetchImpl = getFetchImpl(env);
    const summary = await pingKeepWarmTargets(env, fetchImpl);
    summary.cron = event?.cron || 'disabled';
    console.log('[VinaCore][KeepWarm]', JSON.stringify(summary));

    if (env?.STATUS_KV && ctx?.waitUntil) {
      ctx.waitUntil(env.STATUS_KV.put('last_warm_summary', JSON.stringify(summary), { expirationTtl: 86400 }));
    }
    return summary;
  },
};
