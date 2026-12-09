// ────────────────────────────────────────────────────────────────
// Smart Tourism Aktobe — backend-прокси.
//
// Зачем: и AI-ключ (OpenModel), и Google Places-ключ раньше лежали
// в app.json и уезжали в бинарник приложения открытым текстом.
// Ключи Places API (New) вызываются по REST, а REST-вызовы нельзя
// ограничить bundle id / package name — только по IP, что для
// мобильного приложения бессмысленно. Поэтому Google сам советует
// прокси: https://developers.google.com/maps/api-security-best-practices
//
// Здесь ключи живут только в переменных окружения сервера.
// Приложение ходит сюда и ключей не видит.
// ────────────────────────────────────────────────────────────────
const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json({ limit: '64kb' }));

// Лог обращений: видно, что приложение реально ходит на прокси
// и какие запросы сколько стоят по времени.
app.use((req, res, next) => {
  const started = process.hrtime.bigint();
  res.on('finish', () => {
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    console.log(`${res.statusCode} ${req.method} ${req.originalUrl.split('?')[0]} ${ms.toFixed(0)}ms`);
  });
  next();
});

const PORT = process.env.PORT || 3000;
const OPENMODEL_KEY = process.env.OPENMODEL_KEY || '';
const GOOGLE_PLACES_KEY = process.env.GOOGLE_PLACES_KEY || '';

const OPENMODEL_URL = 'https://api.openmodel.ai/v1/messages';
const PLACES_BASE = 'https://places.googleapis.com/v1';

// Модель и потолок токенов задаёт сервер, а не клиент —
// иначе прокси превращается в бесплатный LLM для кого угодно.
const MODEL = 'deepseek-v4.1-flash';
const MAX_TOKENS_CAP = 1024;

// ── Лимит запросов по IP ─────────────────────────────────────────
// In-memory: сбрасывается при рестарте и не общий между инстансами.
// Для нагрузки уровня городского приложения этого достаточно.
//
// Лимиты разные, потому что разная цена запроса:
//   /ai   — самый дорогой, и человек в чате физически не пишет
//           больше десятка сообщений в минуту;
//   места и фото — на холодном старте приложение запрашивает фото
//           сразу для всех видимых карточек, это законный всплеск
//           в несколько десятков запросов.
const WINDOW_MS = 60_000;
const LIMITS = { ai: 15, general: 150 };
const hits = new Map();

function limiter(bucket) {
  const max = LIMITS[bucket];
  return (req, res, next) => {
    const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.ip;
    const key = `${bucket}:${ip}`;
    const now = Date.now();
    const rec = hits.get(key);
    if (!rec || now > rec.reset) {
      hits.set(key, { count: 1, reset: now + WINDOW_MS });
      return next();
    }
    if (rec.count >= max) {
      res.set('Retry-After', String(Math.ceil((rec.reset - now) / 1000)));
      return res.status(429).json({ error: 'too_many_requests' });
    }
    rec.count++;
    next();
  };
}

// Периодически чистим карту, чтобы не текла память.
setInterval(() => {
  const now = Date.now();
  for (const [key, rec] of hits) if (now > rec.reset) hits.delete(key);
}, WINDOW_MS).unref();

const aiLimit = limiter('ai');
const generalLimit = limiter('general');

// ── AI ───────────────────────────────────────────────────────────
app.post('/ai', aiLimit, async (req, res) => {
  if (!OPENMODEL_KEY) return res.status(503).json({ error: 'ai_not_configured' });

  const { system, messages, max_tokens } = req.body || {};
  if (typeof system !== 'string' || system.length > 8000) {
    return res.status(400).json({ error: 'bad_system' });
  }
  if (!Array.isArray(messages) || messages.length === 0 || messages.length > 20) {
    return res.status(400).json({ error: 'bad_messages' });
  }
  for (const m of messages) {
    if (!m || (m.role !== 'user' && m.role !== 'assistant')) {
      return res.status(400).json({ error: 'bad_role' });
    }
    if (typeof m.content !== 'string' || m.content.length > 4000) {
      return res.status(400).json({ error: 'bad_content' });
    }
  }

  try {
    const upstream = await fetch(OPENMODEL_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': OPENMODEL_KEY,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: MODEL,
        max_tokens: Math.min(Number(max_tokens) || 512, MAX_TOKENS_CAP),
        // deepseek-v4.1-flash — reasoning-модель: без этого она тратит
        // весь бюджет токенов на блоки thinking и возвращает пустой
        // текст. Приложению нужен только готовый ответ.
        thinking: { type: 'disabled' },
        system,
        messages,
      }),
    });
    if (!upstream.ok) {
      // Тело ошибки апстрима наружу не отдаём — там бывают детали ключа.
      console.error('[ai] upstream', upstream.status, await upstream.text());
      return res.status(502).json({ error: 'upstream_error' });
    }
    res.json(await upstream.json());
  } catch (e) {
    console.error('[ai]', e.message);
    res.status(502).json({ error: 'upstream_error' });
  }
});

// ── Google Places ────────────────────────────────────────────────
// Клиент не может передать произвольный URL — только заранее
// разрешённое действие и уже проверенное тело запроса.
const PLACES_ACTIONS = {
  searchText: 'places:searchText',
  searchNearby: 'places:searchNearby',
};

app.post('/places/:action', generalLimit, async (req, res) => {
  if (!GOOGLE_PLACES_KEY) return res.status(503).json({ error: 'places_not_configured' });

  const path = PLACES_ACTIONS[req.params.action];
  if (!path) return res.status(404).json({ error: 'unknown_action' });

  const fieldMask = req.get('X-Goog-FieldMask');
  if (!fieldMask) return res.status(400).json({ error: 'missing_field_mask' });

  try {
    const upstream = await fetch(`${PLACES_BASE}/${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Goog-Api-Key': GOOGLE_PLACES_KEY,
        'X-Goog-FieldMask': fieldMask,
      },
      body: JSON.stringify(req.body || {}),
    });
    const text = await upstream.text();
    if (!upstream.ok) {
      console.error('[places]', req.params.action, upstream.status, text);
      return res.status(502).json({ error: 'upstream_error' });
    }
    res.type('application/json').send(text);
  } catch (e) {
    console.error('[places]', e.message);
    res.status(502).json({ error: 'upstream_error' });
  }
});

// Детали места: id приходит от клиента, поэтому кодируем его в путь.
app.get('/places/details/:id', generalLimit, async (req, res) => {
  if (!GOOGLE_PLACES_KEY) return res.status(503).json({ error: 'places_not_configured' });

  const fieldMask = req.get('X-Goog-FieldMask');
  if (!fieldMask) return res.status(400).json({ error: 'missing_field_mask' });

  const lang = ['kk', 'ru', 'en'].includes(req.query.languageCode) ? req.query.languageCode : 'ru';
  const url = `${PLACES_BASE}/places/${encodeURIComponent(req.params.id)}?languageCode=${lang}`;

  try {
    const upstream = await fetch(url, {
      headers: { 'X-Goog-Api-Key': GOOGLE_PLACES_KEY, 'X-Goog-FieldMask': fieldMask },
    });
    const text = await upstream.text();
    if (!upstream.ok) {
      console.error('[details]', upstream.status, text);
      return res.status(502).json({ error: 'upstream_error' });
    }
    res.type('application/json').send(text);
  } catch (e) {
    console.error('[details]', e.message);
    res.status(502).json({ error: 'upstream_error' });
  }
});

// Фото: отдаём редирект на подписанный Google-URL, чтобы не гонять
// картинки через прокси. Имя фото имеет вид places/<id>/photos/<id>.
app.get('/photo', generalLimit, async (req, res) => {
  if (!GOOGLE_PLACES_KEY) return res.status(503).json({ error: 'places_not_configured' });

  const name = String(req.query.name || '');
  if (!/^places\/[\w-]+\/photos\/[\w-]+$/.test(name)) {
    return res.status(400).json({ error: 'bad_photo_name' });
  }
  const maxW = Math.min(Math.max(Number(req.query.maxWidthPx) || 800, 100), 1600);

  try {
    const upstream = await fetch(
      `${PLACES_BASE}/${name}/media?maxWidthPx=${maxW}&key=${GOOGLE_PLACES_KEY}&skipHttpRedirect=true`
    );
    if (!upstream.ok) {
      console.error('[photo]', upstream.status, await upstream.text());
      return res.status(502).json({ error: 'upstream_error' });
    }
    const data = await upstream.json();
    if (!data.photoUri) return res.status(502).json({ error: 'no_photo_uri' });
    res.redirect(302, data.photoUri);
  } catch (e) {
    console.error('[photo]', e.message);
    res.status(502).json({ error: 'upstream_error' });
  }
});

// ── Контент города: события и новости ────────────────────────────
// Правится в content.json на сервере — приложение подхватывает
// изменения само, без пересборки и без ревью в App Store.
// Читаем с диска на каждый запрос, чтобы правка подхватывалась
// без перезапуска процесса. Файл маленький, это дёшево.
const CONTENT_PATH = path.join(__dirname, 'content.json');

app.get('/content', generalLimit, (_req, res) => {
  try {
    const data = JSON.parse(fs.readFileSync(CONTENT_PATH, 'utf8'));
    res.json({
      events: Array.isArray(data.events) ? data.events : [],
      news: Array.isArray(data.news) ? data.news : [],
    });
  } catch (e) {
    console.error('[content]', e.message);
    res.status(500).json({ error: 'content_unavailable' });
  }
});

// ── Политика конфиденциальности ──────────────────────────────────
// Apple и Google требуют публичный URL политики. Отдаём её отсюда,
// чтобы не заводить отдельный хостинг: https://<прокси>/privacy
app.get('/privacy', (_req, res) => {
  res.sendFile(path.join(__dirname, 'privacy.html'), (err) => {
    if (err) {
      console.error('[privacy]', err.message);
      if (!res.headersSent) res.status(500).send('privacy policy unavailable');
    }
  });
});

// Страница поддержки: App Store Connect требует Support URL
// обязательным полем. Отдаём отсюда, чтобы не заводить сайт.
app.get('/support', (_req, res) => {
  res.sendFile(path.join(__dirname, 'support.html'), (err) => {
    if (err) {
      console.error('[support]', err.message);
      if (!res.headersSent) res.status(500).send('support page unavailable');
    }
  });
});

app.get('/health', (_req, res) =>
  res.json({ ok: true, ai: Boolean(OPENMODEL_KEY), places: Boolean(GOOGLE_PLACES_KEY) })
);

app.listen(PORT, () => console.log(`Smart Tourism proxy on :${PORT}`));
