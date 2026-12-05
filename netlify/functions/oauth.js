// Login OAuth 2.1 mínimo (sem estado) para o claude.ai acessar o /mcp.
// Sem novas variáveis de ambiente: a senha de aprovação é o próprio TASKS_API_TOKEN,
// e os códigos/tokens são assinados (HMAC) com uma chave derivada dele.
// Trocar o TASKS_API_TOKEN invalida todos os acessos já concedidos.
//
// Rotas (via netlify.toml): /.well-known/oauth-protected-resource, /.well-known/oauth-authorization-server,
//   /oauth/register, /oauth/authorize, /oauth/token

const crypto = require('crypto');

const now = () => Math.floor(Date.now() / 1000);
const b64u = (b) => Buffer.from(b).toString('base64url');

function key() {
  const t = process.env.TASKS_API_TOKEN;
  if (!t) throw new Error('TASKS_API_TOKEN ausente.');
  return crypto.createHash('sha256').update('oauth-v1:' + t).digest();
}

const mac = (p) => crypto.createHmac('sha256', key()).update(p).digest('base64url');

function sign(obj) {
  const p = b64u(JSON.stringify(obj));
  return p + '.' + mac(p);
}

function verify(tok, typ) {
  try {
    if (typeof tok !== 'string') return null;
    const parts = tok.split('.');
    if (parts.length !== 2) return null;
    const exp = mac(parts[0]);
    if (parts[1].length !== exp.length || !crypto.timingSafeEqual(Buffer.from(parts[1]), Buffer.from(exp))) return null;
    const o = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
    if (o.t !== typ || !o.exp || o.exp < now()) return null;
    return o;
  } catch (e) {
    return null;
  }
}

const safeEq = (a, b) => {
  const x = Buffer.from(String(a || ''));
  const y = Buffer.from(String(b || ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

const header = (event, name) => {
  const h = event.headers || {};
  return h[name] || h[name.toLowerCase()] || '';
};

function origin(event) {
  const host = header(event, 'x-forwarded-host') || header(event, 'host');
  return 'https://' + host;
}

const send = (statusCode, body, extra) => ({
  statusCode,
  headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': '*', ...(extra || {}) },
  body: typeof body === 'string' ? body : JSON.stringify(body),
});

const oauthError = (statusCode, error, description) => send(statusCode, { error, error_description: description });

function parseBody(event) {
  let raw = event.body || '';
  if (event.isBase64Encoded) raw = Buffer.from(raw, 'base64').toString();
  if (/json/i.test(header(event, 'content-type'))) {
    try { return JSON.parse(raw); } catch (e) { return {}; }
  }
  return Object.fromEntries(new URLSearchParams(raw));
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function page(p, error) {
  const hidden = ['client_id', 'redirect_uri', 'state', 'code_challenge']
    .map((k) => `<input type="hidden" name="${k}" value="${esc(p[k] || '')}">`)
    .join('');
  return {
    statusCode: error ? 401 : 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Frame-Options': 'DENY' },
    body: `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Autorizar acesso</title>
<style>body{font-family:system-ui,sans-serif;max-width:420px;margin:12vh auto;padding:0 20px;color:#1a1a1a}input,button{font-size:16px;padding:12px;width:100%;box-sizing:border-box;margin-top:12px;border-radius:8px}input{border:1px solid #bbb}button{border:0;background:#1a1a1a;color:#fff}.e{color:#b00020}</style></head>
<body><h2>Autorizar o Claude</h2><p>O Claude quer acessar as tarefas do seu app (listar, criar, editar e concluir). Digite o token de acesso para permitir.</p>
${error ? '<p class="e">Token incorreto.</p>' : ''}
<form method="post" action="/oauth/authorize">${hidden}<input type="password" name="password" placeholder="Token de acesso" autocomplete="current-password" required><button type="submit">Autorizar</button></form></body></html>`,
  };
}

function checkAuthorizeParams(p) {
  const client = verify(p.client_id, 'client');
  if (!client) return 'client_id inválido.';
  if (!p.redirect_uri || !client.r.includes(p.redirect_uri)) return 'redirect_uri não registrada.';
  if (!p.code_challenge) return 'code_challenge (PKCE) é obrigatório.';
  return null;
}

function issueTokens(cid) {
  const t = now();
  return {
    access_token: sign({ t: 'access', cid, exp: t + 3600 }),
    token_type: 'Bearer',
    expires_in: 3600,
    refresh_token: sign({ t: 'refresh', cid, exp: t + 60 * 60 * 24 * 180 }),
  };
}

async function handler(event) {
  const qs = event.queryStringParameters || {};
  const path = (event.path || '').replace(/\/+$/, '');
  const route =
    qs.r ||
    (path.endsWith('oauth-protected-resource') || path.endsWith('oauth-protected-resource/mcp') ? 'prm' :
     path.endsWith('oauth-authorization-server') ? 'asm' : path.split('/').pop());

  if (event.httpMethod === 'OPTIONS') {
    return { statusCode: 204, headers: { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': '*', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' }, body: '' };
  }

  try {
    const o = origin(event);

    if (route === 'prm') {
      return send(200, { resource: o + '/mcp', authorization_servers: [o], bearer_methods_supported: ['header'] });
    }

    if (route === 'asm') {
      return send(200, {
        issuer: o,
        authorization_endpoint: o + '/oauth/authorize',
        token_endpoint: o + '/oauth/token',
        registration_endpoint: o + '/oauth/register',
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none'],
      });
    }

    if (route === 'register' && event.httpMethod === 'POST') {
      const b = parseBody(event);
      const uris = Array.isArray(b.redirect_uris) ? b.redirect_uris.filter((u) => typeof u === 'string' && /^https?:\/\//.test(u)).slice(0, 5) : [];
      if (!uris.length) return oauthError(400, 'invalid_redirect_uri', 'Informe redirect_uris http(s).');
      const client_id = sign({ t: 'client', r: uris, exp: now() + 60 * 60 * 24 * 365 * 10 });
      return send(201, {
        client_id,
        client_name: String(b.client_name || 'Claude').slice(0, 80),
        redirect_uris: uris,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      });
    }

    if (route === 'authorize') {
      if (event.httpMethod === 'GET') {
        const err = checkAuthorizeParams(qs);
        if (err) return oauthError(400, 'invalid_request', err);
        return page(qs, false);
      }
      if (event.httpMethod === 'POST') {
        const b = parseBody(event);
        const err = checkAuthorizeParams(b);
        if (err) return oauthError(400, 'invalid_request', err);
        if (!safeEq(b.password, process.env.TASKS_API_TOKEN)) return page(b, true);
        const code = sign({ t: 'code', cid: b.client_id, ru: b.redirect_uri, cc: b.code_challenge, exp: now() + 300 });
        const u = new URL(b.redirect_uri);
        u.searchParams.set('code', code);
        if (b.state) u.searchParams.set('state', b.state);
        return { statusCode: 302, headers: { Location: u.toString(), 'Cache-Control': 'no-store' }, body: '' };
      }
    }

    if (route === 'token' && event.httpMethod === 'POST') {
      const b = parseBody(event);
      if (b.grant_type === 'authorization_code') {
        const c = verify(b.code, 'code');
        if (!c || c.cid !== b.client_id || c.ru !== b.redirect_uri) return oauthError(400, 'invalid_grant', 'Código inválido ou expirado.');
        const challenge = crypto.createHash('sha256').update(String(b.code_verifier || '')).digest('base64url');
        if (!b.code_verifier || !safeEq(challenge, c.cc)) return oauthError(400, 'invalid_grant', 'PKCE inválido.');
        return send(200, issueTokens(c.cid));
      }
      if (b.grant_type === 'refresh_token') {
        const r = verify(b.refresh_token, 'refresh');
        if (!r) return oauthError(400, 'invalid_grant', 'Refresh token inválido ou expirado.');
        return send(200, issueTokens(r.cid));
      }
      return oauthError(400, 'unsupported_grant_type', 'grant_type não suportado.');
    }

    return oauthError(404, 'not_found', 'Rota desconhecida.');
  } catch (e) {
    return oauthError(500, 'server_error', e.message);
  }
}

module.exports = { handler, verify, origin };
