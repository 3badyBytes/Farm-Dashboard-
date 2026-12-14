/* farm-ai: a small Cloudflare Worker between the farm website and the Claude API.
   - Keeps the Anthropic API key secret (Cloudflare secret ANTHROPIC_API_KEY).
   - Only answers people signed in to an allowed farm: it asks Firestore, with the caller's own
     sign-in token, whether they are an owner or a current worker of that farm.
   - Forwards Messages API requests unchanged except for a fixed model and a few limits. */

const ANTHROPIC = 'https://api.anthropic.com';
const ALLOWED_BETAS = new Set(['server-side-fallback-2026-07-01']);
const memberCache = new Map(); // uid -> { farmId, until }
const usage = new Map(); // uid -> { count, windowStart }

function cors(req, env) {
  const origin = req.headers.get('origin') || '';
  const allowed = (env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const ok = allowed.includes(origin);
  return {
    'access-control-allow-origin': ok ? origin : allowed[0] || '',
    'access-control-allow-methods': 'POST, OPTIONS',
    'access-control-allow-headers': req.headers.get('access-control-request-headers') || '*',
    'access-control-max-age': '86400',
    vary: 'origin'
  };
}
const json = (status, obj, h) => new Response(JSON.stringify(obj), { status, headers: Object.assign({ 'content-type': 'application/json' }, h) });
const apiErr = (status, type, message, h) => json(status, { type: 'error', error: { type, message } }, h);

function decodeJwt(t) {
  try {
    const p = t.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(decodeURIComponent(escape(atob(p + '==='.slice((p.length + 3) % 4)))));
  } catch (e) { return null; }
}

/* Firestore checks the token's signature itself; its security rules decide what this person may read. */
async function farmOf(token, claims, env) {
  const base = (env.FIRESTORE_URL || 'https://firestore.googleapis.com') + '/v1/projects/' + env.FIREBASE_PROJECT_ID + '/databases/(default)/documents/';
  const get = async (path) => {
    const r = await fetch(base + path, { headers: { authorization: 'Bearer ' + token } });
    if (!r.ok) return null;
    return (await r.json()).fields || {};
  };
  const provider = claims.firebase && claims.firebase.sign_in_provider;
  if (provider === 'password') {
    const u = await get('users/' + claims.user_id);
    return u && u.farmId ? u.farmId.stringValue : null;
  }
  if (provider === 'anonymous') {
    const s = await get('sessions/' + claims.user_id);
    if (!s || !s.farmId) return null;
    const farmId = s.farmId.stringValue;
    // readable only while the worker is still on the farm's list with the current code
    return (await get('farms/' + farmId)) ? farmId : null;
  }
  return null;
}

async function authorize(req, env, h) {
    // Who is calling?
    const token = req.headers.get('x-farm-token') || '';
    const claims = decodeJwt(token);
    const now = Date.now() / 1000;
    if (!claims || claims.aud !== env.FIREBASE_PROJECT_ID || !(claims.exp > now) || !claims.user_id) return apiErr(401, 'authentication_error', 'Please sign in again.', h);
    let m = memberCache.get(claims.user_id);
    if (!m || m.until < Date.now()) {
      const farmId = await farmOf(token, claims, env);
      if (!farmId) return apiErr(403, 'permission_error', 'Not a member of a farm.', h);
      m = { farmId, until: Date.now() + 5 * 60 * 1000 };
      memberCache.set(claims.user_id, m);
    }
    const farms = (env.ALLOWED_FARMS || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (!farms.includes('*') && !farms.includes(m.farmId)) return apiErr(403, 'permission_error', 'The assistant is not turned on for this farm (' + m.farmId + ').', h);

    // A simple per-person limit (per server instance) on top of the spend limit set in the Claude Console.
    const limit = Number(env.HOURLY_LIMIT || 120);
    const u = usage.get(claims.user_id) || { count: 0, windowStart: Date.now() };
    if (Date.now() - u.windowStart > 3600e3) { u.count = 0; u.windowStart = Date.now(); }
    if (++u.count > limit) return apiErr(429, 'rate_limit_error', 'Too many requests this hour.', h);
    usage.set(claims.user_id, u);

  return { uid: claims.user_id, farmId: m.farmId };
}

/* Speech to text with Whisper on Cloudflare Workers AI. Body: the recorded audio.
   Query: lang=ar|en, prompt=words that should be spelled right (names, crops...). */
async function transcribe(req, env, h) {
  if (!env.AI) return apiErr(500, 'api_error', 'Speech recognition is not set up on the server.', h);
  const buf = await req.arrayBuffer();
  if (!buf.byteLength) return apiErr(400, 'invalid_request_error', 'No audio', h);
  if (buf.byteLength > 8 * 1024 * 1024) return apiErr(413, 'invalid_request_error', 'Recording too long', h);
  const q = new URL(req.url).searchParams;
  let bin = ''; const bytes = new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  const input = { audio: btoa(bin), vad_filter: true };
  if (q.get('lang') === 'ar' || q.get('lang') === 'en') input.language = q.get('lang');
  if (q.get('prompt')) input.initial_prompt = q.get('prompt').slice(0, 600);
  try {
    const out = await env.AI.run(env.STT_MODEL || '@cf/openai/whisper-large-v3-turbo', input);
    return json(200, { text: String((out && out.text) || '').trim() }, h);
  } catch (e) {
    return apiErr(502, 'api_error', 'Speech recognition failed: ' + ((e && e.message) || e), h);
  }
}

export default {
  async fetch(req, env) {
    const KEY = env.ANTHROPIC_API_KEY || env['ANTHROPIC-KEY'];
    const h = cors(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: h });
    const url = new URL(req.url);
    if (req.method !== 'POST' || !['/v1/messages', '/v1/transcribe', '/v1/selftest-transcribe'].includes(url.pathname)) return apiErr(404, 'not_found_error', 'Not found', h);
    // Temporary check used only while setting up (off unless SELFTEST_SECRET is set at deploy time).
    if (url.pathname === '/v1/selftest-transcribe') return env.SELFTEST_SECRET && req.headers.get('x-selftest') === env.SELFTEST_SECRET ? transcribe(req, env, h) : apiErr(404, 'not_found_error', 'Not found', h);
    if (url.pathname === '/v1/messages' && !KEY) return apiErr(500, 'api_error', 'The farm server has no Claude API key yet.', h);

    const who = await authorize(req, env, h);
    if (who instanceof Response) return who;

    if (url.pathname === '/v1/transcribe') return transcribe(req, env, h);

    // 3. Pin the model and limits, then pass the request through.
    let body;
    try { body = await req.json(); } catch (e) { return apiErr(400, 'invalid_request_error', 'Bad JSON', h); }
    body.model = env.MODEL || 'claude-opus-5-5';
    body.max_tokens = Math.min(Number(body.max_tokens) || 4096, 16000);
    if (Array.isArray(body.tools)) body.tools = body.tools.filter((t) => !t.type || t.type === 'custom'); // only the farm's own tools
    delete body.mcp_servers; delete body.container; delete body.speed;
    const betas = (req.headers.get('anthropic-beta') || '').split(',').map((s) => s.trim()).filter((b) => ALLOWED_BETAS.has(b));
    if (/^claude-haiku/.test(body.model)) { delete body.fallbacks; betas.length = 0; } // Haiku has no server-side fallback

    const up = await fetch((env.ANTHROPIC_URL || ANTHROPIC) + '/v1/messages', {
      method: 'POST',
      headers: Object.assign({
        'content-type': 'application/json',
        'x-api-key': KEY,
        'anthropic-version': req.headers.get('anthropic-version') || '2026-10-21'
      }, betas.length ? { 'anthropic-beta': betas.join(',') } : {}),
      body: JSON.stringify(body)
    });
    const out = new Headers(h);
    out.set('content-type', up.headers.get('content-type') || 'application/json');
    const rid = up.headers.get('request-id'); if (rid) out.set('request-id', rid);
    return new Response(up.body, { status: up.status, headers: out });
  }
};
