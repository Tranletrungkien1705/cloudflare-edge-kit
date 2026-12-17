/**
 * VinaCore Cloud — Safe-Browsing-Clean Cloudflare Edge SSO Broker
 *
 * Enables 0-click cross-app SSO across all 40 *.onrender.com apps WITHOUT ever
 * redirecting the browser to minisso-pw2f.onrender.com/oauth/authorize:
 *   - GET /edge/sso/status    : health & session presence probe
 *   - GET /edge/sso/establish : exchanges a 60s single-use MiniSSO handoff ticket
 *                               for a 14-day HttpOnly vc_edge_rt cookie on this
 *                               clean Cloudflare Edge host, then 302s back to returnTo
 *   - GET /edge/sso/check     : if vc_edge_rt cookie exists, calls MiniSSO server-to-server
 *                               to mint a 60s single-use ticket for target app and 302s to
 *                               {target}/sso-handoff?ticket=... (0 clicks!); otherwise 302s
 *                               to {target}/sso-signin?checked=1 (zero redirect loop!)
 *   - GET /edge/sso/logout    : revokes vc_edge_rt on MiniSSO, clears cookie, 302s to returnTo
 */

const EDGE_RT_COOKIE = 'vc_edge_rt';
const COOKIE_MAX_AGE_SEC = 14 * 24 * 60 * 60; // 14 days
const DEFAULT_SSO_ORIGIN = 'https://vinacore-minisso.vercel.app';
const FALLBACK_SSO_ORIGIN = 'https://minisso-pw2f.onrender.com';

const ALLOWED_VINA_RENDER_HOST =
  /^(mini[a-z0-9-]+|qinvoicelite|macroflowatlas|dropshipopsvn|personalopshub|vinacore-[a-z0-9-]+)(-[a-z0-9-]+)?\.(onrender\.com|vercel\.app)$/i;

export function parseCookieValue(cookieHeader, name) {
  if (!cookieHeader || typeof cookieHeader !== 'string') return '';
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return '';
}

export function sanitizeLocalReturnTo(raw) {
  if (!raw || typeof raw !== 'string') return '/';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    return '/';
  }
  return trimmed;
}

export function isAllowedSsoTarget(rawUrl, env, registryHosts = new Set()) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  const host = parsed.hostname.toLowerCase();
  const allowLocal = env?.ALLOW_LOCAL_SSO_BROKER === '1' || env?.ALLOW_LOCAL_SSO_BROKER === 'true';
  if (allowLocal && (host === '127.0.0.1' || host === 'localhost') && (parsed.protocol === 'http:' || parsed.protocol === 'https:')) {
    return true;
  }
  if (parsed.protocol !== 'https:') return false;
  if (host === 'vinacore-portal.pages.dev' || host === 'vinacore-edge-gateway.kientlt59.workers.dev') {
    return true;
  }
  if (ALLOWED_VINA_RENDER_HOST.test(host) || registryHosts.has(host)) {
    return true;
  }
  const extra = String(env?.SSO_ALLOWED_ORIGINS || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  for (const item of extra) {
    try {
      const u = new URL(item);
      if (u.origin.toLowerCase() === parsed.origin.toLowerCase()) return true;
    } catch {}
  }
  return false;
}

function resolveSsoOrigin(env) {
  const raw = (env?.SSO_ORIGIN || DEFAULT_SSO_ORIGIN).trim().replace(/\/+$/, '');
  return raw || DEFAULT_SSO_ORIGIN;
}

function resolveSsoOriginCandidates(env) {
  const explicit = String(env?.SSO_ORIGIN || '').trim().replace(/\/+$/, '');
  if (explicit) {
    return Array.from(new Set([explicit, explicit === DEFAULT_SSO_ORIGIN ? FALLBACK_SSO_ORIGIN : null].filter(Boolean)));
  }
  return [DEFAULT_SSO_ORIGIN, FALLBACK_SSO_ORIGIN];
}

async function postSsoWithFallback(fetchImpl, env, relativePath, payload, attemptsPerOrigin = 2) {
  const origins = resolveSsoOriginCandidates(env);
  let last = { resp: null, json: null };
  for (const base of origins) {
    const res = await postJsonWithRetry(fetchImpl, `${base}${relativePath}`, payload, attemptsPerOrigin);
    if (res.resp && res.resp.status < 500 && res.resp.status !== 429) {
      return res;
    }
    last = res;
  }
  return last;
}

function buildCookieHeader(value, maxAgeSec, isHttps) {
  const parts = [
    `${EDGE_RT_COOKIE}=${encodeURIComponent(value)}`,
    'Path=/edge/sso',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSec}`,
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

function redirectResponse(location, extraCookies = []) {
  const headers = new Headers({
    Location: location,
    'Cache-Control': 'no-store, no-cache, must-revalidate',
    Pragma: 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  });
  for (const c of extraCookies) headers.append('Set-Cookie', c);
  return new Response(null, { status: 302, headers });
}

async function postJsonWithRetry(fetchImpl, url, payload, attempts = 3) {
  let lastResp = null;
  let lastJson = null;
  for (let i = 0; i < attempts; i++) {
    try {
      const resp = await fetchImpl(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(20000),
      });
      lastResp = resp;
      try {
        lastJson = await resp.json();
      } catch {
        lastJson = null;
      }
      if (resp.status < 500 && resp.status !== 429) {
        return { resp, json: lastJson };
      }
    } catch {
      lastResp = null;
      lastJson = null;
    }
    if (i < attempts - 1) {
      await new Promise(r => setTimeout(r, 900 * (i + 1)));
    }
  }
  return { resp: lastResp, json: lastJson };
}

export async function handleEdgeSsoRequest(request, url, env, ctx, deps) {
  const { fetchImpl, registryHosts = new Set() } = deps;
  const ssoOrigin = resolveSsoOrigin(env);
  const isHttps = url.protocol === 'https:';
  const cookieHeader = request.headers.get('Cookie') || '';
  const edgeRt = parseCookieValue(cookieHeader, EDGE_RT_COOKIE);

  // 1. Health / status probe
  if (url.pathname === '/edge/sso/status') {
    return new Response(
      JSON.stringify({
        ok: true,
        service: 'vinacore-edge-sso-broker',
        ssoOrigin,
        hasSession: Boolean(edgeRt),
        cookieName: EDGE_RT_COOKIE,
      }),
      {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      }
    );
  }

  // 2. Establish central broker cookie right after login on any VinaCore app
  if (url.pathname === '/edge/sso/establish') {
    const ticket = (url.searchParams.get('ticket') || '').trim();
    const rawReturn = (url.searchParams.get('returnTo') || '').trim();
    if (!isAllowedSsoTarget(rawReturn, env, registryHosts)) {
      return new Response(JSON.stringify({ error: 'INVALID_RETURN_ORIGIN' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
      });
    }

    const cookies = [];
    if (ticket) {
      const { resp, json } = await postSsoWithFallback(fetchImpl, env, '/api/auth/handoff/exchange', {
        ticket,
        targetOrigin: url.origin,
      });
      if (resp?.ok && json?.refreshToken) {
        cookies.push(buildCookieHeader(json.refreshToken, COOKIE_MAX_AGE_SEC, isHttps));
      }
    }
    return redirectResponse(rawReturn, cookies);
  }

  // 3. Silent cross-app SSO check (0-click if central vc_edge_rt is active!)
  if (url.pathname === '/edge/sso/check') {
    const rawTarget = (url.searchParams.get('target') || '').trim();
    const safeReturn = sanitizeLocalReturnTo(url.searchParams.get('returnTo'));
    if (!isAllowedSsoTarget(rawTarget, env, registryHosts)) {
      return new Response(JSON.stringify({ error: 'INVALID_TARGET_ORIGIN' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
      });
    }

    const targetOrigin = new URL(rawTarget).origin;
    const fallbackSignin = `${targetOrigin}/sso-signin?checked=1&returnTo=${encodeURIComponent(safeReturn)}`;

    if (!edgeRt) {
      return redirectResponse(fallbackSignin);
    }

    const { resp, json } = await postSsoWithFallback(fetchImpl, env, '/api/auth/handoff/mint', {
      refreshToken: edgeRt,
      targetOrigin,
    });

    if (resp?.ok && json?.ticket) {
      const handoffUrl =
        `${targetOrigin}/sso-handoff` +
        `?ticket=${encodeURIComponent(json.ticket)}` +
        `&returnTo=${encodeURIComponent(safeReturn)}`;
      return redirectResponse(handoffUrl);
    }

    // Revoked or permanently invalid refresh token -> clear dead broker cookie so we don't retry it forever
    const clearCookies = [];
    if (resp && (resp.status === 401 || resp.status === 403)) {
      clearCookies.push(buildCookieHeader('', 0, isHttps));
    }
    return redirectResponse(fallbackSignin, clearCookies);
  }

  // 4. Centralized Single Logout across all 40 apps
  if (url.pathname === '/edge/sso/logout') {
    const rawReturn = (url.searchParams.get('returnTo') || '').trim();
    const safeDest = isAllowedSsoTarget(rawReturn, env, registryHosts) ? rawReturn : 'https://vinacore-portal.pages.dev/';

    if (edgeRt) {
      // Await revocation so MiniSSO DB marks the entire session + all apps' refresh tokens revoked BEFORE browser redirects!
      await postSsoWithFallback(fetchImpl, env, '/api/auth/handoff/revoke', {
        refreshToken: edgeRt,
        reason: 'EdgeSsoGlobalLogout',
      }, 2).catch(() => {});
    }

    return redirectResponse(safeDest, [buildCookieHeader('', 0, isHttps)]);
  }

  return new Response(JSON.stringify({ error: 'UNKNOWN_SSO_ROUTE' }), {
    status: 404,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}
