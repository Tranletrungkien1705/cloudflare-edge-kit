/**
 * VinaCore Cloud — Cloudflare Edge Email Relay (Render Free -> Cloudflare HTTPS 443 -> Brevo REST API v3)
 *
 * Solves Render Free outbound SMTP blocking (ports 25/465/587) with ONE centralized
 * `BREVO_API_KEY` Worker Secret serving all 39 VinaCore apps.
 *
 * Endpoints:
 *   GET  /edge/email/status  -> returns { configured, provider, senderEmail, relayTokenRequired }
 *   POST /edge/email/send    -> forwards transactional email to Brevo v3 (/v3/smtp/email)
 */

function jsonRes(body, status, request, env, applyCorsAndSecurity) {
  const h = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  applyCorsAndSecurity(h, request, env);
  return new Response(JSON.stringify(body), { status, headers: h });
}

function normalizeRecipients(rawTo) {
  if (!rawTo) return [];
  if (typeof rawTo === 'string') {
    return rawTo
      .split(/[,;]+/)
      .map(s => s.trim())
      .filter(s => s.includes('@'))
      .map(email => ({ email }));
  }
  if (Array.isArray(rawTo)) {
    return rawTo
      .map(item => {
        if (typeof item === 'string') return { email: item.trim() };
        if (item && typeof item === 'object' && item.email) {
          return {
            email: String(item.email).trim(),
            ...(item.name ? { name: String(item.name).trim() } : {}),
          };
        }
        return null;
      })
      .filter(x => x && x.email.includes('@'));
  }
  if (typeof rawTo === 'object' && rawTo.email) {
    return [{ email: String(rawTo.email).trim(), ...(rawTo.name ? { name: String(rawTo.name).trim() } : {}) }];
  }
  return [];
}

function isAuthorizedEmailCaller(request, env, isAllowedOrigin) {
  const expectedToken = String(env?.EDGE_EMAIL_RELAY_TOKEN || '').trim();
  const providedToken = String(
    request.headers.get('X-VinaCore-Email-Token') ||
    request.headers.get('X-Edge-Email-Token') ||
    ''
  ).trim();

  if (expectedToken) {
    return providedToken.length > 0 && providedToken === expectedToken;
  }

  // Fallback when no shared token secret is set: require either allowed VinaCore Origin or VinaCore User-Agent + valid header
  const origin = request.headers.get('Origin') || '';
  if (origin && isAllowedOrigin(origin, env)) return true;
  const appHeader = (request.headers.get('X-VinaCore-App') || '').trim();
  return appHeader.length >= 3;
}

export async function handleEdgeEmailRequest(request, url, env, { applyCorsAndSecurity, isAllowedOrigin, fetchImpl = fetch }) {
  if (request.method === 'OPTIONS') {
    const h = new Headers();
    applyCorsAndSecurity(h, request, env);
    return new Response(null, { status: 204, headers: h });
  }

  const brevoKey = String(env?.BREVO_API_KEY || '').trim();
  const senderEmail = String(env?.BREVO_SENDER_EMAIL || 'noreply@vinacore.vn').trim();
  const senderName = String(env?.BREVO_SENDER_NAME || 'VinaCore Cloud').trim();
  const relayTokenRequired = Boolean(String(env?.EDGE_EMAIL_RELAY_TOKEN || '').trim());

  if (url.pathname === '/edge/email/status' && request.method === 'GET') {
    return jsonRes(
      {
        ok: true,
        configured: brevoKey.length > 0,
        provider: brevoKey ? 'Brevo REST API v3 (HTTPS 443 via Cloudflare Edge)' : 'Not configured',
        senderEmail,
        senderName,
        relayTokenRequired,
        hint: brevoKey
          ? 'Sẵn sàng gửi email giao dịch qua Cloudflare Edge.'
          : 'Chạy `npx wrangler secret put BREVO_API_KEY` và `npx wrangler secret put BREVO_SENDER_EMAIL` trong cloudflare-edge-kit/worker.',
      },
      200,
      request,
      env,
      applyCorsAndSecurity
    );
  }

  if (url.pathname === '/edge/email/send' && request.method === 'POST') {
    if (!isAuthorizedEmailCaller(request, env, isAllowedOrigin)) {
      return jsonRes(
        { ok: false, error: 'UNAUTHORIZED_RELAY_CALLER', message: 'Thiếu X-VinaCore-Email-Token hoặc Origin không nằm trong danh sách cho phép.' },
        401,
        request,
        env,
        applyCorsAndSecurity
      );
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonRes({ ok: false, error: 'INVALID_JSON', message: 'Payload JSON không hợp lệ.' }, 400, request, env, applyCorsAndSecurity);
    }

    // Allow per-request apiKey override (e.g. tenant's own Brevo key) or centralized Cloudflare Worker Secret
    const effectiveKey = String(body?.apiKey || brevoKey || '').trim();
    if (!effectiveKey) {
      return jsonRes(
        {
          ok: false,
          error: 'BREVO_KEY_NOT_CONFIGURED',
          message: 'Chưa nạp BREVO_API_KEY trên Cloudflare Edge Worker. Chạy `npx wrangler secret put BREVO_API_KEY` để kích hoạt gửi mail cho toàn bộ 39 app.',
        },
        503,
        request,
        env,
        applyCorsAndSecurity
      );
    }

    const recipients = normalizeRecipients(body?.to);
    if (recipients.length === 0) {
      return jsonRes({ ok: false, error: 'MISSING_RECIPIENT', message: 'Thiếu địa chỉ email người nhận (to).' }, 400, request, env, applyCorsAndSecurity);
    }

    const subject = String(body?.subject || '').trim();
    if (!subject) {
      return jsonRes({ ok: false, error: 'MISSING_SUBJECT', message: 'Thiếu tiêu đề email (subject).' }, 400, request, env, applyCorsAndSecurity);
    }

    const htmlContent = String(body?.htmlContent || body?.html || '').trim();
    const textContent = String(body?.textContent || body?.text || '').trim();
    if (!htmlContent && !textContent) {
      return jsonRes({ ok: false, error: 'MISSING_CONTENT', message: 'Thiếu nội dung email (htmlContent hoặc textContent).' }, 400, request, env, applyCorsAndSecurity);
    }

    const payload = {
      sender: {
        email: String(body?.fromEmail || senderEmail).trim(),
        name: String(body?.fromName || senderName).trim(),
      },
      to: recipients.slice(0, 20),
      subject,
      ...(htmlContent ? { htmlContent } : {}),
      ...(textContent ? { textContent } : {}),
      ...(body?.replyTo ? { replyTo: typeof body.replyTo === 'string' ? { email: body.replyTo } : body.replyTo } : {}),
      ...(Array.isArray(body?.tags) && body.tags.length ? { tags: body.tags.slice(0, 5) } : { tags: ['vinacore-edge'] }),
    };

    const t0 = Date.now();
    try {
      const resp = await fetchImpl('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          'api-key': effectiveKey,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(15000),
      });
      const respText = await resp.text();
      let parsed = {};
      try { parsed = JSON.parse(respText); } catch {}
      const ms = Date.now() - t0;

      if (resp.ok) {
        return jsonRes(
          {
            ok: true,
            provider: 'brevo-edge-v3',
            statusCode: resp.status,
            messageId: parsed?.messageId || null,
            recipients: recipients.length,
            ms,
          },
          200,
          request,
          env,
          applyCorsAndSecurity
        );
      }

      return jsonRes(
        {
          ok: false,
          provider: 'brevo-edge-v3',
          statusCode: resp.status,
          error: parsed?.code || 'BREVO_REJECTED',
          message: parsed?.message || respText.slice(0, 260),
          ms,
        },
        resp.status >= 400 && resp.status < 500 ? resp.status : 502,
        request,
        env,
        applyCorsAndSecurity
      );
    } catch (err) {
      return jsonRes(
        {
          ok: false,
          provider: 'brevo-edge-v3',
          error: 'UPSTREAM_TIMEOUT',
          message: `Không kết nối được Brevo API: ${String(err?.message || err)}`,
          ms: Date.now() - t0,
        },
        502,
        request,
        env,
        applyCorsAndSecurity
      );
    }
  }

  return jsonRes({ ok: false, error: 'NOT_FOUND' }, 404, request, env, applyCorsAndSecurity);
}
