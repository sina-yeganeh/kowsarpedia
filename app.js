/*
 * کوثرپدیا — برنامه‌ی سمت مرورگر (بدون هیچ وابستگی خارجی)
 *
 * قرارداد فایل‌ها (اسکریپت‌های dev و build باید دقیقاً همین را بسازند):
 *
 *   meta.json  — همیشه بدون رمز و بدون هیچ محتوای خصوصی
 *     حالت توسعه:
 *       { "v": 1, "mode": "dev", "payload": "payload.json" }
 *     حالت منتشرشده:
 *       { "v": 1, "mode": "encrypted", "payload": "data.bin",
 *         "kdf": { "name": "PBKDF2", "hash": "SHA-256", "iterations": 600000, "salt": "<base64>" },
 *         "hint": "راهنمای اختیاری رمز" }
 *
 *   payload.json (فقط حالت توسعه) = buildPayload() در scripts/lib.mjs
 *     عکس‌ها مستقیم از media/<نام فایل> خوانده می‌شوند.
 *
 *   data.bin       = IV (۱۲ بایت) ‖ AES-256-GCM( gzip( JSON.stringify(buildPayload({ mediaNames })) ) )
 *   media/<opaque> = IV (۱۲ بایت) ‖ AES-256-GCM( بایت‌های خام فایل )
 *     opaque = payload.media[نام فایل] = opaqueName(rawKey, نام فایل)
 *
 *   کلید = PBKDF2-SHA256( normalizePassword(رمز), salt, iterations ) ← AES-GCM 256 بیتی
 *   (همان deriveKey / encryptBytes / gzip در scripts/lib.mjs)
 */
(function () {
  'use strict';

  const SESSION_KEY = 'kowsarpedia:session-key';
  const REMEMBER_KEY = 'kowsarpedia:remembered-key';
  const THEME_KEY = 'kowsarpedia:theme';
  const TIME_ZONE = 'Asia/Tehran';
  const FA_DIGITS = '۰۱۲۳۴۵۶۷۸۹';
  const AR_DIGITS = '٠١٢٣٤٥٦٧٨٩';
  const MAX_MESSAGE_HITS = 300;

  // =====================================================================
  //  ابزارهای عمومی
  // =====================================================================

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    })[ch]);
  }

  function toFaDigits(value) {
    return String(value).replace(/\d/g, (digit) => FA_DIGITS[digit]);
  }

  function formatNumber(value) {
    return Number(value).toLocaleString('fa-IR');
  }

  function splitOnce(value, separator) {
    const index = value.indexOf(separator);
    if (index < 0) return [value, null];
    return [value.slice(0, index), value.slice(index + separator.length)];
  }

  function truncate(text, length) {
    const chars = [...String(text)];
    return chars.length > length ? chars.slice(0, length).join('') + '…' : chars.join('');
  }

  function safeColor(color, fallback = '#888888') {
    return /^#[0-9a-f]{3,8}$/i.test(String(color || '')) ? color : fallback;
  }

  // باید دقیقاً مثل normalizePassword در scripts/lib.mjs باشد
  function normalizePassword(password) {
    const persianDigits = '۰۱۲۳۴۵۶۷۸۹';
    const arabicDigits = '٠١٢٣٤٥٦٧٨٩';
    return String(password)
      .normalize('NFC')
      .replace(/[يى]/g, 'ی')
      .replace(/ك/g, 'ک')
      .replace(/[\u200c\u200d\u200e\u200f\u0640]/g, '')
      .replace(/[\u2010-\u2015\u2212]/g, '-')
      .replace(/[۰-۹]/g, (digit) => String(persianDigits.indexOf(digit)))
      .replace(/[٠-٩]/g, (digit) => String(arabicDigits.indexOf(digit)))
      .replace(/\s+/g, ' ')
      .trim()
      .toLowerCase();
  }

  // برای جستجو: ی/ک عربی، اعراب، نیم‌فاصله و ارقام فارسی یکسان می‌شوند
  function normalizeSearch(value) {
    return String(value ?? '')
      .normalize('NFC')
      .replace(/[يى]/g, 'ی')
      .replace(/ك/g, 'ک')
      .replace(/[ةۀ]/g, 'ه')
      .replace(/[أإآ]/g, 'ا')
      .replace(/ؤ/g, 'و')
      .replace(/[\u064B-\u065F\u0670\u0640\u200c\u200d\u200e\u200f]/g, '')
      .replace(/[۰-۹]/g, (digit) => String(FA_DIGITS.indexOf(digit)))
      .replace(/[٠-٩]/g, (digit) => String(AR_DIGITS.indexOf(digit)))
      .toLowerCase();
  }

  // باید دقیقاً مثل safeSlug در scripts/lib.mjs باشد
  function safeSlug(value) {
    return String(value)
      .normalize('NFC')
      .trim()
      .replace(/[\\/:*?"<>|#%{}\[\]^`]/g, '')
      .replace(/\s+/g, '-')
      .replace(/-+/g, '-')
      .replace(/^[-.]+|[-.]+$/g, '');
  }

  const CHAR_VARIANTS = { 'ی': 'یيى', 'ک': 'کك', 'ه': 'هةۀ', 'ا': 'اأإآ', 'و': 'وؤ' };
  const IGNORABLE = '[\\u064B-\\u065F\\u0670\\u0640\\u200c\\u200d\\u200e\\u200f]*';

  function buildHighlighter(query) {
    const terms = normalizeSearch(query).split(/\s+/).filter(Boolean);
    if (!terms.length) return null;
    const patterns = terms.map((term) =>
      [...term]
        .map((ch) => {
          if (/\d/.test(ch)) return `[${ch}${FA_DIGITS[ch]}${AR_DIGITS[ch]}]`;
          if (CHAR_VARIANTS[ch]) return `[${CHAR_VARIANTS[ch]}]`;
          return ch.replace(/[\^$\\.*+?()[\]{}|\/]/g, '\\$&');
        })
        .join(IGNORABLE)
    );
    patterns.sort((a, b) => b.length - a.length);
    return new RegExp(`(${patterns.join('|')})`, 'giu');
  }

  function renderPlain(text, highlighter) {
    if (!highlighter) return escapeHtml(text);
    let html = '';
    let last = 0;
    for (const match of text.matchAll(highlighter)) {
      if (!match[0]) continue;
      html += escapeHtml(text.slice(last, match.index)) + '<mark>' + escapeHtml(match[0]) + '</mark>';
      last = match.index + match[0].length;
    }
    return html + escapeHtml(text.slice(last));
  }

  const URL_RE = /https?:\/\/[^\s<>"]+[^\s<>".,;:!?)\]}'،؛]/g;

  // متن پیام: امن، با پیوند خودکار، خط‌شکنی و برجسته‌سازی جستجو
  function renderMessageText(text, highlighter) {
    let html = '';
    let last = 0;
    for (const match of String(text).matchAll(URL_RE)) {
      html += renderPlain(text.slice(last, match.index), highlighter);
      html += `<a href="${escapeHtml(match[0])}" target="_blank" rel="noopener noreferrer">${renderPlain(match[0], highlighter)}</a>`;
      last = match.index + match[0].length;
    }
    html += renderPlain(String(text).slice(last), highlighter);
    return html.replace(/\n/g, '<br>');
  }

  // =====================================================================
  //  رمزنگاری (Web Crypto)
  // =====================================================================

  function base64ToBytes(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function bytesToBase64(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
  }

  async function deriveKey(password, kdf) {
    const material = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(normalizePassword(password)),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        hash: kdf.hash || 'SHA-256',
        salt: base64ToBytes(kdf.salt),
        iterations: kdf.iterations,
      },
      material,
      { name: 'AES-GCM', length: 256 },
      true,
      ['decrypt']
    );
  }

  function importRawKey(base64) {
    return crypto.subtle.importKey('raw', base64ToBytes(base64), { name: 'AES-GCM' }, true, ['decrypt']);
  }

  async function exportRawKey(key) {
    return bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('raw', key)));
  }

  async function decryptBytes(key, buffer) {
    const bytes = new Uint8Array(buffer);
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: bytes.subarray(0, 12) },
      key,
      bytes.subarray(12)
    );
    return new Uint8Array(plain);
  }

  async function gunzipText(bytes) {
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
    return new Response(stream).text();
  }

  async function decryptPayload(key, buffer) {
    let plain;
    try {
      plain = await decryptBytes(key, buffer);
    } catch (error) {
      const wrong = new Error('رمز اشتباه است.');
      wrong.code = 'WRONG_PASSWORD';
      throw wrong;
    }
    return JSON.parse(await gunzipText(plain));
  }

  // =====================================================================
  //  مارک‌داون و پیوندهای ویکی
  // =====================================================================

  const META_KEYS = {
    title: ['title', 'عنوان'],
    tags: ['tags', 'tag', 'categories', 'برچسب', 'برچسب‌ها', 'دسته', 'دسته‌ها'],
    aliases: ['aliases', 'نام‌های دیگر', 'نام-های-دیگر'],
    image: ['image', 'تصویر', 'عکس'],
    caption: ['caption', 'زیرنویس'],
  };
  const RESERVED_META = new Set(Object.values(META_KEYS).flat());
  const SPECIAL_LINK = /^(پیام|msg|message|روز|day)\s*[:：]/i;

  function parseFrontMatter(source) {
    const meta = {};
    const match = source.match(/^---\n([\s\S]*?)\n---[ \t]*(?:\n|$)/);
    if (!match) return { meta, body: source };
    for (const line of match[1].split('\n')) {
      const [key, value] = splitOnce(line, ':');
      if (value === null || !key.trim()) continue;
      meta[key.trim()] = value.trim().replace(/^(["'])(.*)\1$/, '$2');
    }
    return { meta, body: source.slice(match[0].length) };
  }

  function pickMeta(meta, keys) {
    for (const key of keys) {
      if (meta[key]) return meta[key];
    }
    return '';
  }

  function splitList(value) {
    return String(value || '')
      .replace(/^\[|\]$/g, '')
      .split(/[,،]/)
      .map((item) => item.trim())
      .filter(Boolean);
  }

  function stripInline(text) {
    return String(text)
      .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/\[\[([^\]]+)\]\]/g, (_, inner) => {
        const [target, label] = splitOnce(inner, '|');
        if (label !== null) return label.trim();
        return SPECIAL_LINK.test(target.trim()) ? '💬' : target.trim();
      })
      .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
      .replace(/\*\*|__|~~|==|`/g, '')
      .replace(/\*/g, '')
      .trim();
  }

  function mediaFileFromSrc(src) {
    let file = String(src).trim().replace(/^<|>$/g, '');
    try {
      file = decodeURIComponent(file);
    } catch (error) {
      // نام فایل درصدی نبود
    }
    return file.replace(/^(\.{1,2}\/)*/, '').replace(/^(content\/)?media\//, '');
  }

  function renderImage(src, alt, ctx) {
    if (/^https?:/i.test(src)) {
      return `<a href="${escapeHtml(src)}" target="_blank" rel="noopener noreferrer">🖼️ ${escapeHtml(alt || src)}</a>`;
    }
    const file = mediaFileFromSrc(src);
    if (!ctx.data.hasMedia(file)) {
      return `<span class="broken">🖼️ ${escapeHtml(alt || file)} (عکس پیدا نشد)</span>`;
    }
    const message = ctx.data.photoMessageByFile.get(file);
    const href = message ? ` data-href="${messageHref(message)}"` : '';
    const caption = alt ? `<span class="caption">${renderInline(alt, ctx)}</span>` : '';
    return (
      `<span class="figure"><span class="media-frame">` +
      `<img data-media="${escapeHtml(file)}" data-zoom data-caption="${escapeHtml(alt)}"${href} alt="${escapeHtml(alt)}">` +
      `</span>${caption}</span>`
    );
  }

  function renderLink(href, label, ctx) {
    const inner = renderInline(label, ctx);
    if (/^(https?:|mailto:)/i.test(href)) {
      return `<a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${inner}</a>`;
    }
    if (href.startsWith('#/')) return `<a href="${escapeHtml(href)}">${inner}</a>`;
    const file = mediaFileFromSrc(href);
    if (ctx.data.hasMedia(file)) return renderImage(href, label, ctx);
    // پیوند نسبی به یک صفحه‌ی دیگر: [متن](اسم-صفحه)
    return renderWikiLink(`${href.replace(/\.md$/i, '')}|${label}`, ctx);
  }

  function renderWikiLink(inner, ctx) {
    const [targetRaw, labelRaw] = splitOnce(inner, '|');
    const target = targetRaw.trim();
    const label = labelRaw === null ? null : labelRaw.trim();

    const messageMatch = target.match(/^(?:پیام|msg|message)\s*[:：]\s*(-?[\d۰-۹]+)$/i);
    if (messageMatch) {
      const id = Number(normalizeSearch(messageMatch[1]));
      const message = ctx.data.messageById.get(id);
      if (!message) {
        return `<span class="broken" title="این پیام پیدا نشد">${escapeHtml(label || 'پیام ' + toFaDigits(id))}</span>`;
      }
      const text = label || `«${truncate(message.text || mediaLabel(message.media), 40)}»`;
      return `<a class="msg-link" href="${messageHref(message)}">💬 ${escapeHtml(text)}</a>`;
    }

    const dayMatch = target.match(/^(?:روز|day)\s*[:：]\s*(\d{4}-\d\d-\d\d)$/i);
    if (dayMatch) {
      return `<a class="msg-link" href="#/chat/${dayMatch[1]}">📅 ${escapeHtml(label || formatDay(dayMatch[1]))}</a>`;
    }

    const [pageName] = splitOnce(target, '#');
    const article = ctx.data.findArticle(pageName);
    const text = label || pageName;
    if (article) {
      return `<a class="wikilink" href="#/wiki/${encodeURIComponent(article.slug)}">${escapeHtml(text)}</a>`;
    }
    return (
      `<a class="wikilink new" href="#/wiki/${encodeURIComponent(safeSlug(pageName))}" ` +
      `title="این صفحه هنوز نوشته نشده">${escapeHtml(text)}</a>`
    );
  }

  function renderInline(text, ctx) {
    const tokens = [];
    const stash = (html) => `\u0000${tokens.push(html) - 1}\u0000`;
    let s = String(text);
    s = s.replace(/`([^`]+)`/g, (_, code) => stash(`<code>${escapeHtml(code)}</code>`));
    s = s.replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, (_, alt, src) => stash(renderImage(src, alt, ctx)));
    s = s.replace(/\[\[([^\]]+)\]\]/g, (_, inner) => stash(renderWikiLink(inner, ctx)));
    s = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, href) => stash(renderLink(href, label, ctx)));
    s = s.replace(URL_RE, (url) => stash(`<a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(url)}</a>`));
    s = escapeHtml(s)
      .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
      .replace(/__(.+?)__/g, '<strong>$1</strong>')
      .replace(/(^|[^*])\*([^*\s][^*]*?)\*/g, '$1<em>$2</em>')
      .replace(/~~(.+?)~~/g, '<del>$1</del>')
      .replace(/==(.+?)==/g, '<mark>$1</mark>');
    return s.replace(/\u0000(\d+)\u0000/g, (_, index) => tokens[Number(index)]);
  }

  const LIST_ITEM = /^\s*(?:[-*+]|\d+[.)]|[۰-۹]+[.)])\s+(.*)$/;
  const BLOCK_START = /^(#{1,6}\s|```|>|\s*(?:[-*+]|\d+[.)]|[۰-۹]+[.)])\s+|\|)/;

  function renderMarkdown(body, ctx) {
    const lines = String(body).replace(/\r\n/g, '\n').split('\n');
    const html = [];
    const headings = ctx.headings || [];
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      if (!line.trim()) {
        i += 1;
        continue;
      }

      if (/^```/.test(line)) {
        const code = [];
        i += 1;
        while (i < lines.length && !/^```\s*$/.test(lines[i])) code.push(lines[i++]);
        i += 1;
        html.push(`<pre><code>${escapeHtml(code.join('\n'))}</code></pre>`);
        continue;
      }

      const heading = line.match(/^(#{1,6})\s+(.+?)\s*#*\s*$/);
      if (heading) {
        const level = heading[1].length;
        const text = heading[2];
        i += 1;
        if (level === 1 && ctx.title && stripInline(text) === ctx.title) continue;
        const id = `h-${headings.length + 1}`;
        headings.push({ level, id, text: stripInline(text) });
        html.push(`<h${level} id="${id}">${renderInline(text, ctx)}</h${level}>`);
        continue;
      }

      if (/^((\*\s*){3,}|(-\s*){3,}|(_\s*){3,})$/.test(line.trim())) {
        html.push('<hr>');
        i += 1;
        continue;
      }

      if (/^>\s?/.test(line)) {
        const quoted = [];
        while (i < lines.length && /^>\s?/.test(lines[i])) quoted.push(lines[i++].replace(/^>\s?/, ''));
        const inner = renderMarkdown(quoted.join('\n'), { ...ctx, headings: [] });
        html.push(`<blockquote>${inner.html}</blockquote>`);
        continue;
      }

      if (LIST_ITEM.test(line)) {
        const ordered = /^\s*(\d+|[۰-۹]+)[.)]\s+/.test(line);
        const items = [];
        while (i < lines.length) {
          const item = lines[i].match(LIST_ITEM);
          if (item) {
            items.push(item[1]);
            i += 1;
          } else if (lines[i].trim() && /^\s{2,}/.test(lines[i]) && items.length) {
            items[items.length - 1] += '\n' + lines[i].trim();
            i += 1;
          } else {
            break;
          }
        }
        const tag = ordered ? 'ol' : 'ul';
        const rendered = items.map((item) => {
          const task = item.match(/^\[( |x|X)\]\s+([\s\S]*)$/);
          const content = task ? task[2] : item;
          const box = task ? (task[1] === ' ' ? '☐ ' : '☑ ') : '';
          return `<li>${box}${content.split('\n').map((part) => renderInline(part, ctx)).join('<br>')}</li>`;
        });
        html.push(`<${tag}>${rendered.join('')}</${tag}>`);
        continue;
      }

      if (/^\|.*\|\s*$/.test(line.trim()) && i + 1 < lines.length && /^\|?\s*:?-{2,}/.test(lines[i + 1].trim())) {
        const splitRow = (row) => row.trim().replace(/^\||\|$/g, '').split('|').map((cell) => cell.trim());
        const head = splitRow(line);
        const rows = [];
        i += 2;
        while (i < lines.length && /^\|/.test(lines[i].trim())) rows.push(splitRow(lines[i++]));
        html.push(
          '<div class="table-wrap"><table><thead><tr>' +
            head.map((cell) => `<th>${renderInline(cell, ctx)}</th>`).join('') +
            '</tr></thead><tbody>' +
            rows.map((row) => `<tr>${row.map((cell) => `<td>${renderInline(cell, ctx)}</td>`).join('')}</tr>`).join('') +
            '</tbody></table></div>'
        );
        continue;
      }

      const paragraph = [line];
      i += 1;
      while (i < lines.length && lines[i].trim() && !BLOCK_START.test(lines[i])) paragraph.push(lines[i++]);
      html.push(`<p>${paragraph.map((part) => renderInline(part, ctx)).join('<br>')}</p>`);
    }

    return { html: html.join('\n'), headings };
  }

  function prepareArticle(raw) {
    const slug = String(raw.slug).normalize('NFC');
    const { meta, body } = parseFrontMatter(String(raw.source || '').replace(/\r\n/g, '\n'));
    const heading = body.match(/^#\s+(.+?)\s*#*\s*$/m);
    const title = pickMeta(meta, META_KEYS.title) || (heading ? stripInline(heading[1]) : slug.replace(/-/g, ' '));
    const tags = splitList(pickMeta(meta, META_KEYS.tags));
    const aliases = splitList(pickMeta(meta, META_KEYS.aliases));
    const linkTargets = [...body.matchAll(/\[\[([^\]]+)\]\]/g)]
      .map((match) => splitOnce(splitOnce(match[1], '|')[0], '#')[0].trim())
      .filter((target) => target && !SPECIAL_LINK.test(target));
    const plain = stripInline(body.replace(/```[\s\S]*?```/g, ' ').replace(/^#+\s+/gm, ''));
    const summaryLine = body
      .split('\n')
      .map((line) => line.trim())
      .find((line) => line && !/^(#|!\[|```|\||>|-{3,}|[-*+]\s)/.test(line));
    return {
      slug,
      title,
      meta,
      body,
      tags,
      aliases,
      linkTargets,
      summary: summaryLine ? truncate(stripInline(summaryLine), 150) : '',
      searchTitle: normalizeSearch([title, ...aliases].join(' ')),
      searchText: normalizeSearch(`${title} ${aliases.join(' ')} ${tags.join(' ')} ${plain}`),
    };
  }

  function articleKey(name) {
    return normalizeSearch(safeSlug(name));
  }

  // =====================================================================
  //  داده‌ها
  // =====================================================================

  function buildData(payload, mode) {
    const config = payload.config || {};
    const people = (config.people || []).map((person, index) => ({
      ...person,
      color: safeColor(person.color),
      side: index === 0 ? 'a' : 'b',
    }));
    const messages = Array.isArray(payload.messages) ? payload.messages : [];
    const data = {
      mode,
      builtAt: payload.builtAt || null,
      config: { title: config.title || 'کوثرپدیا', tagline: config.tagline || '' },
      people,
      personByKey: new Map(people.map((person) => [person.key, person])),
      messages,
      messageById: new Map(),
      days: [],
      dayByKey: new Map(),
      photos: [],
      photoMessageByFile: new Map(),
      mediaNames: payload.media || null,
      articles: [],
      articleByKey: new Map(),
      backlinks: new Map(),
      tags: new Map(),
    };

    for (const message of messages) {
      data.messageById.set(message.id, message);
      const key = String(message.t || '').slice(0, 10) || 'نامعلوم';
      let day = data.dayByKey.get(key);
      if (!day) {
        day = { key, messages: [] };
        data.dayByKey.set(key, day);
        data.days.push(day);
      }
      day.messages.push(message);
      if (message.media && message.media.type === 'photo' && message.media.file) {
        data.photos.push(message);
        data.photoMessageByFile.set(message.media.file, message);
      }
    }

    data.hasMedia = (file) => {
      if (mode === 'dev') return Boolean(file);
      return Boolean(data.mediaNames && Object.prototype.hasOwnProperty.call(data.mediaNames, file));
    };
    data.findArticle = (name) => data.articleByKey.get(articleKey(name)) || null;

    data.articles = (payload.articles || []).map(prepareArticle);
    data.articles.sort((a, b) => a.title.localeCompare(b.title, 'fa'));
    for (const article of data.articles) data.articleByKey.set(articleKey(article.slug), article);
    for (const article of data.articles) {
      for (const name of [article.title, ...article.aliases]) {
        const key = articleKey(name);
        if (!data.articleByKey.has(key)) data.articleByKey.set(key, article);
      }
    }
    for (const article of data.articles) {
      for (const target of article.linkTargets) {
        const linked = data.findArticle(target);
        if (!linked || linked === article) continue;
        if (!data.backlinks.has(linked.slug)) data.backlinks.set(linked.slug, new Set());
        data.backlinks.get(linked.slug).add(article);
      }
      for (const tag of article.tags) {
        if (!data.tags.has(tag)) data.tags.set(tag, []);
        data.tags.get(tag).push(article);
      }
    }
    return data;
  }

  // =====================================================================
  //  قالب‌بندی تاریخ، آدم‌ها و رسانه
  // =====================================================================

  const dayFormatter = new Intl.DateTimeFormat('fa-IR-u-ca-persian', {
    weekday: 'long',
    day: 'numeric',
    month: 'long',
    year: 'numeric',
    timeZone: TIME_ZONE,
  });
  const shortDayFormatter = new Intl.DateTimeFormat('fa-IR-u-ca-persian', {
    day: 'numeric',
    month: 'long',
    timeZone: TIME_ZONE,
  });
  const fullDateFormatter = new Intl.DateTimeFormat('fa-IR-u-ca-persian', {
    day: 'numeric',
    month: 'long',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    timeZone: TIME_ZONE,
  });

  function dayDate(key) {
    return new Date(`${key}T12:00:00+03:30`);
  }

  function formatDay(key) {
    const date = dayDate(key);
    if (Number.isNaN(date.getTime())) return key;
    const parts = Object.fromEntries(dayFormatter.formatToParts(date).map((part) => [part.type, part.value]));
    return `${parts.weekday} ${parts.day} ${parts.month} ${parts.year}`;
  }

  function formatShortDay(key) {
    const date = dayDate(key);
    return Number.isNaN(date.getTime()) ? key : shortDayFormatter.format(date);
  }

  function formatTime(t) {
    return toFaDigits(String(t || '').slice(11, 16));
  }

  function formatMessageDate(message) {
    return `${formatShortDay(String(message.t).slice(0, 10))}، ساعت ${formatTime(message.t)}`;
  }

  function messageHref(message) {
    return `#/chat/${String(message.t).slice(0, 10)}?m=${message.id}`;
  }

  let data = null;

  function personOf(key) {
    return (
      (data && data.personByKey.get(key)) || {
        key,
        name: key || 'ناشناس',
        emoji: '👤',
        color: '#888888',
        side: 'b',
      }
    );
  }

  function personBadge(key) {
    const person = personOf(key);
    return `<span class="person" style="--pc:${person.color}">${escapeHtml(person.emoji || '')} ${escapeHtml(person.name)}</span>`;
  }

  const MEDIA_INFO = {
    photo: ['🖼️', 'عکس'],
    sticker: ['🩷', 'استیکر'],
    animation: ['🎞️', 'گیف'],
    video: ['🎬', 'ویدیو'],
    voice: ['🎤', 'پیام صوتی'],
    round: ['⏺️', 'ویدیوی دایره‌ای'],
    audio_file: ['🎵', 'آهنگ'],
    file: ['📎', 'فایل'],
  };

  function mediaLabel(media) {
    if (!media) return '';
    const [icon, name] = MEDIA_INFO[media.type] || ['📦', media.title || 'پیوست'];
    if (media.type === 'sticker' && media.emoji) return `${media.emoji} استیکر`;
    if ((media.type === 'audio_file' || media.type === 'file') && media.title) return `${icon} ${media.title}`;
    return `${icon} ${name}`;
  }

  function messagePreview(message, length = 80) {
    if (!message) return '';
    if (message.text) return truncate(message.text.replace(/\s+/g, ' '), length);
    return mediaLabel(message.media);
  }

  function mediaImage(message, extraClass = '') {
    const file = message.media.file;
    const caption = message.text ? truncate(message.text.replace(/\s+/g, ' '), 140) : '';
    return (
      `<span class="media-frame ${extraClass}"><img data-media="${escapeHtml(file)}" data-zoom ` +
      `data-caption="${escapeHtml(caption)}" data-href="${messageHref(message)}" alt="${escapeHtml(caption)}"></span>`
    );
  }

  // =====================================================================
  //  رسانه (عکس‌های رمزشده با بارگذاری تنبل)
  // =====================================================================

  const state = { meta: null, key: null, payload: null, encrypted: null };
  const mediaCache = new Map();
  let mediaObserver = null;

  function mimeFor(file) {
    const extension = String(file).split('.').pop().toLowerCase();
    return {
      jpg: 'image/jpeg',
      jpeg: 'image/jpeg',
      png: 'image/png',
      gif: 'image/gif',
      webp: 'image/webp',
      svg: 'image/svg+xml',
      avif: 'image/avif',
    }[extension] || 'application/octet-stream';
  }

  async function loadMedia(file) {
    if (data.mode === 'dev') return `media/${encodeURIComponent(file)}`;
    const opaque = data.mediaNames && data.mediaNames[file];
    if (!opaque) throw new Error(`media not published: ${file}`);
    const response = await fetch(`media/${opaque}`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const bytes = await decryptBytes(state.key, await response.arrayBuffer());
    return URL.createObjectURL(new Blob([bytes], { type: mimeFor(file) }));
  }

  function mediaUrl(file) {
    if (!mediaCache.has(file)) {
      mediaCache.set(
        file,
        loadMedia(file).catch((error) => {
          mediaCache.delete(file);
          throw error;
        })
      );
    }
    return mediaCache.get(file);
  }

  function loadImage(img) {
    const frame = img.closest('.media-frame');
    if (frame) frame.classList.add('loading');
    mediaUrl(img.dataset.media)
      .then((url) => {
        img.src = url;
      })
      .catch((error) => {
        console.warn('عکس باز نشد', img.dataset.media, error);
        if (frame) frame.classList.add('broken');
      })
      .finally(() => {
        if (frame) frame.classList.remove('loading');
      });
    img.addEventListener('error', () => frame && frame.classList.add('broken'), { once: true });
  }

  function hydrateMedia(root) {
    const images = root.querySelectorAll('img[data-media]:not([src])');
    if (!('IntersectionObserver' in window)) {
      images.forEach(loadImage);
      return;
    }
    if (!mediaObserver) {
      mediaObserver = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (!entry.isIntersecting) continue;
            mediaObserver.unobserve(entry.target);
            loadImage(entry.target);
          }
        },
        { rootMargin: '800px 0px' }
      );
    }
    images.forEach((img) => mediaObserver.observe(img));
  }

  // =====================================================================
  //  صفحه‌ها
  // =====================================================================

  function emptyArticlesHint() {
    return (
      '<div class="empty">' +
      '<p>هنوز هیچ مقاله‌ای نوشته نشده.</p>' +
      '<p>برای نوشتن، یک فایل Markdown در پوشه‌ی <code dir="ltr">content/articles</code> بساز؛ اسم فایل نشانی صفحه می‌شود.</p>' +
      '<ul class="syntax">' +
      '<li>پیوند به صفحه‌ی دیگر: <code dir="ltr">[[اسم صفحه]]</code></li>' +
      '<li>پیوند به یک پیام: <code dir="ltr">[[پیام:170915]]</code></li>' +
      '<li>گذاشتن عکس: <code dir="ltr">![توضیح](photo.jpg)</code></li>' +
      '</ul>' +
      '</div>'
    );
  }

  function articleListItem(article) {
    const summary = article.summary ? `<span class="summary">${escapeHtml(article.summary)}</span>` : '';
    return `<li><a href="#/wiki/${encodeURIComponent(article.slug)}">${escapeHtml(article.title)}</a>${summary}</li>`;
  }

  function pickRandomMessage() {
    const candidates = data.messages.filter(
      (message) => message.text && !message.fwd && message.text.length >= 25 && message.text.length <= 400
    );
    const pool = candidates.length ? candidates : data.messages.filter((message) => message.text);
    return pool.length ? pool[Math.floor(Math.random() * pool.length)] : null;
  }

  function renderQuote(message) {
    if (!message) return '<p class="muted">هنوز پیامی وارد نشده.</p>';
    const person = personOf(message.s);
    return (
      `<blockquote class="quote" style="--pc:${person.color}">` +
      `<p>${renderMessageText(message.text || mediaLabel(message.media))}</p>` +
      `<footer>— ${escapeHtml(person.emoji || '')} ${escapeHtml(person.name)}، ` +
      `<a href="${messageHref(message)}">${escapeHtml(formatMessageDate(message))}</a></footer></blockquote>`
    );
  }

  function viewHome() {
    const { config, articles, messages, days, photos, people } = data;
    const recentDays = days.slice(-10).reverse();
    const recentPhotos = photos.slice(-8).reverse();
    const html = `
      <section class="card home-hero">
        <h1>${escapeHtml(config.title)}</h1>
        <p class="tagline">${escapeHtml(config.tagline)}</p>
        <p class="hero-stats">${formatNumber(articles.length)} مقاله · ${formatNumber(messages.length)} پیام در ${formatNumber(days.length)} روز · ${formatNumber(photos.length)} عکس</p>
        <div class="people-row">${people.map((person) => personBadge(person.key)).join('')}</div>
      </section>
      <div class="home-grid">
        <section class="card">
          <h2>📚 مقاله‌ها</h2>
          ${articles.length
            ? `<ul class="article-list">${articles.slice(0, 12).map(articleListItem).join('')}</ul>` +
              (articles.length > 12 ? '<a class="more" href="#/articles">همه‌ی صفحه‌ها ←</a>' : '')
            : emptyArticlesHint()}
        </section>
        <section class="card">
          <h2>🎲 از گفتگوها</h2>
          <div id="random-quote">${renderQuote(pickRandomMessage())}</div>
          <p><button class="ghost-btn" type="button" data-action="another-quote">یکی دیگر</button></p>
        </section>
        <section class="card">
          <h2>📅 روزها</h2>
          ${recentDays.length
            ? `<ul class="day-list">${recentDays
                .map((day) => `<li><a href="#/chat/${day.key}">${escapeHtml(formatDay(day.key))}</a><span class="count">${formatNumber(day.messages.length)} پیام</span></li>`)
                .join('')}</ul>`
            : '<p class="muted">هنوز گفتگویی وارد نشده.</p>'}
          ${days.length > recentDays.length ? '<a class="more" href="#/chat">همه‌ی روزها ←</a>' : ''}
        </section>
        ${recentPhotos.length
          ? `<section class="card wide">
              <h2>🖼️ تازه‌ترین عکس‌ها</h2>
              <div class="thumb-row">${recentPhotos.map((message) => mediaImage(message)).join('')}</div>
              <a class="more" href="#/gallery">همه‌ی عکس‌ها ←</a>
            </section>`
          : ''}
      </div>`;
    return { title: 'صفحه‌ی اصلی', html };
  }

  function renderInfobox(article, ctx) {
    const image = pickMeta(article.meta, META_KEYS.image);
    const caption = pickMeta(article.meta, META_KEYS.caption);
    const rows = Object.entries(article.meta).filter(([key, value]) => value && !RESERVED_META.has(key));
    if (!image && !rows.length) return '';
    const rowsHtml = rows
      .map(([key, value]) => `<tr><th>${escapeHtml(key)}</th><td>${renderInline(value, ctx)}</td></tr>`)
      .join('');
    return (
      `<aside class="infobox"><div class="infobox-title">${escapeHtml(article.title)}</div>` +
      (image ? renderImage(image, caption, ctx) : '') +
      (rows.length ? `<table>${rowsHtml}</table>` : '') +
      '</aside>'
    );
  }

  function viewArticle(name) {
    const article = data.findArticle(name);
    if (!article) return viewMissingArticle(name);
    const ctx = { data, title: article.title };
    const { html, headings } = renderMarkdown(article.body, ctx);
    const tocItems = headings.filter((heading) => heading.level <= 3);
    const toc = tocItems.length >= 3
      ? `<nav class="toc"><b>فهرست</b><ol>${tocItems
          .map((heading) => `<li class="lvl-${heading.level}"><a href="#" data-scroll="${heading.id}">${escapeHtml(heading.text)}</a></li>`)
          .join('')}</ol></nav>`
      : '';
    const tags = article.tags.length
      ? `<div class="tags">برچسب‌ها: ${article.tags
          .map((tag) => `<a class="tag" href="#/tag/${encodeURIComponent(tag)}">${escapeHtml(tag)}</a>`)
          .join(' · ')}</div>`
      : '';
    const backlinks = [...(data.backlinks.get(article.slug) || [])];
    const backlinksHtml = backlinks.length
      ? `<section class="backlinks"><h2>پیوند به این صفحه</h2><ul>${backlinks
          .map((item) => `<li><a href="#/wiki/${encodeURIComponent(item.slug)}">${escapeHtml(item.title)}</a></li>`)
          .join('')}</ul></section>`
      : '';
    return {
      title: article.title,
      html: `
        <article class="card article">
          <header class="article-head">
            <h1>${escapeHtml(article.title)}</h1>
            <p class="from">از ${escapeHtml(data.config.title)}، دانشنامه‌ی آزاد دونفره</p>
          </header>
          ${renderInfobox(article, ctx)}
          ${toc}
          <div class="prose">${html || '<p class="muted">این صفحه هنوز خالی است.</p>'}</div>
          ${tags}
          ${backlinksHtml}
          <footer class="article-foot">منبع: <code>content/articles/${escapeHtml(article.slug)}.md</code></footer>
        </article>`,
    };
  }

  function viewMissingArticle(name) {
    const slug = safeSlug(name);
    const query = String(name).replace(/-/g, ' ');
    return {
      title: name,
      html: `
        <article class="card article">
          <header class="article-head"><h1>${escapeHtml(query)}</h1></header>
          <p>کوثرپدیا هنوز صفحه‌ای با این نام ندارد.</p>
          <div class="empty">
            <p>برای ساختنش فایل <code>content/articles/${escapeHtml(slug)}.md</code> را بساز و دوباره منتشر کن.</p>
          </div>
          <p><a href="#/search?q=${encodeURIComponent(query)}">جستجوی «${escapeHtml(query)}» در کوثرپدیا ←</a></p>
        </article>`,
    };
  }

  function viewArticles() {
    if (!data.articles.length) {
      return { title: 'همه‌ی صفحه‌ها', html: `<div class="card"><h1 class="page-title">همه‌ی صفحه‌ها</h1>${emptyArticlesHint()}</div>` };
    }
    const groups = new Map();
    for (const article of data.articles) {
      const letter = [...article.title.trim()][0] || '؟';
      if (!groups.has(letter)) groups.set(letter, []);
      groups.get(letter).push(article);
    }
    const tags = [...data.tags.keys()].sort((a, b) => a.localeCompare(b, 'fa'));
    const html = `
      <div class="card">
        <h1 class="page-title">همه‌ی صفحه‌ها</h1>
        <p class="page-sub">${formatNumber(data.articles.length)} صفحه</p>
        ${[...groups.entries()]
          .map(([letter, items]) => `<section class="letter-group"><h2>${escapeHtml(letter)}</h2><ul class="columns">${items
            .map((article) => `<li><a href="#/wiki/${encodeURIComponent(article.slug)}">${escapeHtml(article.title)}</a></li>`)
            .join('')}</ul></section>`)
          .join('')}
      </div>
      ${tags.length
        ? `<div class="card"><h2>🏷️ برچسب‌ها</h2>${tags
            .map((tag) => `<a class="tag" href="#/tag/${encodeURIComponent(tag)}">${escapeHtml(tag)}</a> <span class="count">(${formatNumber(data.tags.get(tag).length)})</span>`)
            .join(' · ')}</div>`
        : ''}`;
    return { title: 'همه‌ی صفحه‌ها', html };
  }

  function viewTag(tag) {
    const articles = data.tags.get(tag) || [];
    return {
      title: `برچسب: ${tag}`,
      html: `
        <div class="card">
          <h1 class="page-title">🏷️ ${escapeHtml(tag)}</h1>
          <p class="page-sub">${formatNumber(articles.length)} صفحه با این برچسب</p>
          ${articles.length
            ? `<ul class="article-list">${articles.map(articleListItem).join('')}</ul>`
            : '<p class="muted">هیچ صفحه‌ای این برچسب را ندارد.</p>'}
        </div>`,
    };
  }

  function renderReactions(message) {
    if (!message.react || !message.react.length) return '';
    return message.react
      .map((reaction) => {
        const names = (reaction.by || []).map((key) => personOf(key).name).join('، ');
        const count = (reaction.by || []).length > 1 ? ' ' + toFaDigits(reaction.by.length) : '';
        return `<span class="react" title="${escapeHtml(names)}">${escapeHtml(reaction.e)}${count}</span>`;
      })
      .join('');
  }

  function renderMediaBlock(message) {
    const media = message.media;
    if (!media) return '';
    if (media.type === 'photo' && media.file) return mediaImage(message);
    if (media.type === 'sticker' && media.emoji) {
      return `<div class="sticker" title="استیکر">${escapeHtml(media.emoji)}</div>`;
    }
    const [icon, name] = MEDIA_INFO[media.type] || ['📦', 'پیوست'];
    const title = media.title && !['Sticker', 'Animation', 'Video file', 'Voice message', 'Video message'].includes(media.title)
      ? media.title
      : name;
    const details = [media.status, 'در خروجی تلگرام ذخیره نشده'].filter(Boolean).join(' · ');
    return `<div class="media-chip"><span class="ico">${icon}</span><span>${escapeHtml(title)}<small>${escapeHtml(details)}</small></span></div>`;
  }

  function minutesOf(t) {
    return Number(String(t).slice(11, 13)) * 60 + Number(String(t).slice(14, 16));
  }

  function renderMessage(message, previous, highlighter) {
    const person = personOf(message.s);
    const continued =
      previous && previous.s === message.s && minutesOf(message.t) - minutesOf(previous.t) <= 3 && !message.fwd;
    const parts = [];
    if (!continued) parts.push(`<div class="sender">${escapeHtml(person.emoji || '')} ${escapeHtml(person.name)}</div>`);
    if (message.fwd) parts.push(`<div class="fwd">↪️ بازارسال از <b>${escapeHtml(message.fwd)}</b></div>`);
    if (message.reply) {
      const original = data.messageById.get(message.reply);
      if (original) {
        const author = personOf(original.s);
        parts.push(
          `<a class="reply" style="--rc:${author.color}" href="${messageHref(original)}">` +
            `<b>${escapeHtml(author.name)}</b><span>${escapeHtml(messagePreview(original))}</span></a>`
        );
      } else {
        parts.push('<span class="reply" style="--rc:#888"><span>پاسخ به پیامی که در این خروجی نیست</span></span>');
      }
    }
    parts.push(renderMediaBlock(message));
    if (message.text) parts.push(`<div class="text" dir="auto">${renderMessageText(message.text, highlighter)}</div>`);
    parts.push(
      `<div class="meta">${renderReactions(message)}` +
        `<a class="time" href="${messageHref(message)}" title="${escapeHtml(formatMessageDate(message))}">${formatTime(message.t)}</a></div>`
    );
    return (
      `<div class="msg side-${person.side}${continued ? ' cont' : ''}" id="m-${message.id}">` +
      `<div class="bubble" style="--pc:${person.color}">${parts.join('')}</div></div>`
    );
  }

  function viewChat(dayKey, query) {
    if (!data.days.length) {
      return { title: 'گفتگوها', html: '<div class="card"><h1 class="page-title">گفتگوها</h1><p class="muted">هنوز گفتگویی وارد نشده.</p></div>' };
    }
    const index = data.days.findIndex((day) => day.key === dayKey);
    if (index < 0) {
      return { title: 'روز پیدا نشد', html: '<div class="card"><h1 class="page-title">این روز در آرشیو نیست</h1><p><a href="#/chat">رفتن به گفتگوها ←</a></p></div>' };
    }
    const day = data.days[index];
    const previousDay = data.days[index - 1];
    const nextDay = data.days[index + 1];
    const focusId = Number(query.get('m')) || null;
    const highlighter = query.get('q') ? buildHighlighter(query.get('q')) : null;

    const options = data.days
      .map((item) => `<option value="${item.key}"${item.key === day.key ? ' selected' : ''}>${escapeHtml(formatDay(item.key))} (${formatNumber(item.messages.length)})</option>`)
      .join('');
    const navLink = (target, label, arrow, side) =>
      target
        ? `<a class="nav-btn" href="#/chat/${target.key}">${side === 'prev' ? arrow + ' ' : ''}<span class="label">${label}</span>${side === 'next' ? ' ' + arrow : ''}</a>`
        : `<span class="nav-btn disabled">${side === 'prev' ? arrow + ' ' : ''}<span class="label">${label}</span>${side === 'next' ? ' ' + arrow : ''}</span>`;

    const perPerson = data.people
      .map((person) => `${escapeHtml(person.name)} ${formatNumber(day.messages.filter((message) => message.s === person.key).length)}`)
      .join(' · ');

    const bubbles = [];
    let previous = null;
    for (const message of day.messages) {
      bubbles.push(renderMessage(message, previous, highlighter));
      previous = message;
    }

    const html = `
      <div class="chat-head">
        ${navLink(previousDay, 'روز قبل', '→', 'prev')}
        <select data-day-select aria-label="انتخاب روز">${options}</select>
        ${navLink(nextDay, 'روز بعد', '←', 'next')}
      </div>
      <p class="chat-summary">${formatNumber(day.messages.length)} پیام · ${perPerson}</p>
      <div class="chat">${bubbles.join('')}</div>
      <div class="chat-foot">
        ${navLink(previousDay, 'روز قبل', '→', 'prev')}
        ${navLink(nextDay, 'روز بعد', '←', 'next')}
      </div>`;

    const after = () => {
      const target = focusId ? document.getElementById(`m-${focusId}`) : null;
      if (target) {
        const top = target.getBoundingClientRect().top + window.scrollY - window.innerHeight / 2 + target.offsetHeight / 2;
        window.scrollTo(0, Math.max(0, top));
        target.classList.add('flash');
      } else {
        window.scrollTo(0, 0);
      }
    };
    return { title: `گفتگوی ${formatDay(day.key)}`, html, after };
  }

  function viewGallery() {
    if (!data.photos.length) {
      return { title: 'عکس‌ها', html: '<div class="card"><h1 class="page-title">عکس‌ها</h1><p class="muted">هنوز عکسی نیست.</p></div>' };
    }
    const groups = new Map();
    for (const message of data.photos) {
      const key = String(message.t).slice(0, 10);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(message);
    }
    const html = `
      <div class="card">
        <h1 class="page-title">عکس‌ها</h1>
        <p class="page-sub">${formatNumber(data.photos.length)} عکس از گفتگوها — برای بزرگ‌کردن روی عکس بزن.</p>
        ${[...groups.entries()]
          .map(([key, messages]) => `
            <h2 class="gallery-day"><a href="#/chat/${key}">${escapeHtml(formatDay(key))}</a></h2>
            <div class="gallery">${messages
              .map((message) => `<div class="thumb">${mediaImage(message)}<small>${personOf(message.s).emoji || ''} ${formatTime(message.t)}</small></div>`)
              .join('')}</div>`)
          .join('')}
      </div>`;
    return { title: 'عکس‌ها', html };
  }

  function findSnippet(text, highlighter) {
    const clean = String(text);
    if ([...clean].length <= 260 || !highlighter) return truncate(clean, 260);
    const match = new RegExp(highlighter.source, 'iu').exec(clean);
    const index = match ? match.index : 0;
    const start = Math.max(0, index - 90);
    const end = Math.min(clean.length, index + 170);
    return (start > 0 ? '…' : '') + clean.slice(start, end) + (end < clean.length ? '…' : '');
  }

  function viewSearch(rawQuery) {
    const query = String(rawQuery || '').trim();
    const form = `
      <form class="search-page-form" data-search-form>
        <input type="search" name="q" value="${escapeHtml(query)}" placeholder="چه چیزی را پیدا کنم؟" aria-label="جستجو">
        <button type="submit">جستجو</button>
      </form>`;
    if (!query) {
      return { title: 'جستجو', html: `<div class="card search-page"><h1 class="page-title">جستجو</h1>${form}<p class="muted">در مقاله‌ها و همه‌ی پیام‌ها جستجو می‌شود.</p></div>` };
    }

    const terms = normalizeSearch(query).split(/\s+/).filter(Boolean);
    const highlighter = buildHighlighter(query);
    const normalizedQuery = terms.join(' ');

    const articleHits = data.articles
      .filter((article) => terms.every((term) => article.searchText.includes(term)))
      .map((article) => ({
        article,
        score: (article.searchTitle === normalizedQuery ? 100 : 0) + terms.filter((term) => article.searchTitle.includes(term)).length * 10,
      }))
      .sort((a, b) => b.score - a.score);
    const exact = data.findArticle(query);

    const messageHits = [];
    for (const message of data.messages) {
      if (message._search === undefined) {
        message._search = normalizeSearch([message.text, message.fwd, message.media && message.media.title].filter(Boolean).join(' '));
      }
      if (message._search && terms.every((term) => message._search.includes(term))) messageHits.push(message);
    }
    const shownMessages = messageHits.slice(0, MAX_MESSAGE_HITS);
    const q = encodeURIComponent(query);

    const html = `
      <div class="card search-page">
        <h1 class="page-title">جستجوی «${escapeHtml(query)}»</h1>
        ${form}
        ${exact
          ? `<div class="notice">صفحه‌ی <a href="#/wiki/${encodeURIComponent(exact.slug)}"><b>${escapeHtml(exact.title)}</b></a> وجود دارد.</div>`
          : `<div class="notice">صفحه‌ای به نام «${escapeHtml(query)}» نیست؛ <a class="wikilink new" href="#/wiki/${encodeURIComponent(safeSlug(query))}">ساختنش</a>.</div>`}
        <h2>📚 مقاله‌ها (${formatNumber(articleHits.length)})</h2>
        ${articleHits.length
          ? articleHits
              .map(({ article }) => `<div class="hit"><a href="#/wiki/${encodeURIComponent(article.slug)}"><b>${renderPlain(article.title, highlighter)}</b></a>` +
                (article.summary ? `<div class="hit-body muted">${renderPlain(article.summary, highlighter)}</div>` : '') + '</div>')
              .join('')
          : '<p class="muted">در مقاله‌ها چیزی پیدا نشد.</p>'}
      </div>
      <div class="card search-page">
        <h2>💬 پیام‌ها (${formatNumber(messageHits.length)})</h2>
        ${messageHits.length > shownMessages.length ? `<p class="muted">فقط ${formatNumber(shownMessages.length)} نتیجه‌ی اول نمایش داده شده؛ جستجو را دقیق‌تر کن.</p>` : ''}
        ${shownMessages.length
          ? shownMessages
              .map((message) => `
                <div class="hit">
                  <div class="hit-head">${personBadge(message.s)}
                    <a href="${messageHref(message)}&q=${q}">${escapeHtml(formatMessageDate(message))}</a>
                    ${message.fwd ? `<span>↪️ ${escapeHtml(message.fwd)}</span>` : ''}
                  </div>
                  <div class="hit-body" dir="auto">${renderMessageText(findSnippet(message.text || mediaLabel(message.media), highlighter), highlighter)}</div>
                </div>`)
              .join('')
          : '<p class="muted">در پیام‌ها چیزی پیدا نشد.</p>'}
      </div>`;
    return { title: `جستجو: ${query}`, html };
  }

  function viewStats() {
    const { messages, people, days } = data;
    if (!messages.length) {
      return { title: 'آمار', html: '<div class="card"><h1 class="page-title">آمار</h1><p class="muted">هنوز پیامی نیست.</p></div>' };
    }
    const emojiRe = /\p{Extended_Pictographic}/gu;
    const stats = new Map(people.map((person) => [person.key, {
      messages: 0, words: 0, photos: 0, stickers: 0, replies: 0, reactions: 0, longest: null, emojis: new Map(),
    }]));
    const hours = new Array(24).fill(0);
    const reactionCounts = new Map();
    const allEmojis = new Map();

    for (const message of messages) {
      const stat = stats.get(message.s);
      hours[Number(String(message.t).slice(11, 13))] += 1;
      for (const reaction of message.react || []) {
        reactionCounts.set(reaction.e, (reactionCounts.get(reaction.e) || 0) + (reaction.by || []).length);
        for (const key of reaction.by || []) {
          if (stats.has(key)) stats.get(key).reactions += 1;
        }
      }
      if (!stat) continue;
      stat.messages += 1;
      if (message.reply) stat.replies += 1;
      if (message.media && message.media.type === 'photo') stat.photos += 1;
      if (message.media && message.media.type === 'sticker') stat.stickers += 1;
      if (message.text && !message.fwd) {
        stat.words += message.text.split(/\s+/).filter(Boolean).length;
        if (!stat.longest || message.text.length > stat.longest.text.length) stat.longest = message;
        for (const emoji of message.text.match(emojiRe) || []) {
          stat.emojis.set(emoji, (stat.emojis.get(emoji) || 0) + 1);
          allEmojis.set(emoji, (allEmojis.get(emoji) || 0) + 1);
        }
      }
    }

    const busiestDay = days.reduce((best, day) => (day.messages.length > best.messages.length ? day : best), days[0]);
    const busiestHour = hours.indexOf(Math.max(...hours));
    const maxDay = Math.max(...days.map((day) => day.messages.length));
    const maxHour = Math.max(...hours);
    const total = messages.length;
    const topEmojis = (map, count) => [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, count);
    const emojiCloud = (entries) => entries.length
      ? `<div class="emoji-cloud">${entries.map(([emoji, count]) => `<span>${escapeHtml(emoji)}<small>${formatNumber(count)}</small></span>`).join('')}</div>`
      : '<p class="muted">—</p>';

    const row = (label, pick) =>
      `<tr><td>${label}</td>${people.map((person) => `<td>${pick(stats.get(person.key), person)}</td>`).join('')}</tr>`;

    const html = `
      <div class="card">
        <h1 class="page-title">آمار</h1>
        <p class="page-sub">از ${escapeHtml(formatDay(days[0].key))} تا ${escapeHtml(formatDay(days[days.length - 1].key))}</p>
        <div class="stat-grid">
          <div class="stat"><b>${formatNumber(total)}</b><span>پیام</span></div>
          <div class="stat"><b>${formatNumber(days.length)}</b><span>روز گفتگو</span></div>
          <div class="stat"><b>${formatNumber(Math.round(total / days.length))}</b><span>پیام در روز</span></div>
          <div class="stat"><b>${formatNumber(data.photos.length)}</b><span>عکس</span></div>
          <div class="stat"><b>${toFaDigits(String(busiestHour).padStart(2, '0'))}:۰۰</b><span>شلوغ‌ترین ساعت</span></div>
          <div class="stat"><b><a href="#/chat/${busiestDay.key}">${escapeHtml(formatShortDay(busiestDay.key))}</a></b><span>شلوغ‌ترین روز (${formatNumber(busiestDay.messages.length)})</span></div>
        </div>
      </div>
      <div class="card">
        <h2>سهم هر نفر</h2>
        <div class="share">${people
          .map((person) => {
            const share = (stats.get(person.key).messages / total) * 100;
            return `<div style="--pc:${person.color};width:${share.toFixed(2)}%">${escapeHtml(person.emoji || '')} ${escapeHtml(person.name)} ${toFaDigits(Math.round(share))}٪</div>`;
          })
          .join('')}</div>
        <div class="table-wrap"><table class="compare-table">
          <thead><tr><th></th>${people.map((person) => `<th>${personBadge(person.key)}</th>`).join('')}</tr></thead>
          <tbody>
            ${row('پیام', (stat) => formatNumber(stat.messages))}
            ${row('کلمه', (stat) => formatNumber(stat.words))}
            ${row('میانگین کلمه در پیام', (stat) => formatNumber(stat.messages ? Math.round((stat.words / stat.messages) * 10) / 10 : 0))}
            ${row('پاسخ (ریپلای)', (stat) => formatNumber(stat.replies))}
            ${row('واکنش داده', (stat) => formatNumber(stat.reactions))}
            ${row('عکس', (stat) => formatNumber(stat.photos))}
            ${row('استیکر', (stat) => formatNumber(stat.stickers))}
            ${row('بلندترین پیام', (stat) => stat.longest
              ? `<a href="${messageHref(stat.longest)}">${formatNumber([...stat.longest.text].length)} حرف</a>`
              : '—')}
            ${row('ایموجی محبوب', (stat) => topEmojis(stat.emojis, 3).map(([emoji]) => escapeHtml(emoji)).join(' ') || '—')}
          </tbody>
        </table></div>
      </div>
      <div class="card">
        <h2>پیام‌ها در هر روز</h2>
        <div class="bars">${days
          .map((day) => `<a class="bar" href="#/chat/${day.key}" title="${escapeHtml(formatDay(day.key))}: ${formatNumber(day.messages.length)} پیام"><i style="--h:${((day.messages.length / maxDay) * 100).toFixed(1)}%"></i><span>${escapeHtml(formatShortDay(day.key))}</span></a>`)
          .join('')}</div>
      </div>
      <div class="card">
        <h2>پیام‌ها در ساعت‌های شبانه‌روز</h2>
        <div class="bars hours">${hours
          .map((count, hour) => `<div class="bar" title="ساعت ${toFaDigits(hour)}: ${formatNumber(count)} پیام"><i style="--h:${maxHour ? ((count / maxHour) * 100).toFixed(1) : 0}%"></i><span>${toFaDigits(hour)}</span></div>`)
          .join('')}</div>
      </div>
      <div class="card">
        <h2>ایموجی‌های پرکاربرد</h2>
        ${emojiCloud(topEmojis(allEmojis, 24))}
        <h2 style="margin-top:18px">واکنش‌ها</h2>
        ${emojiCloud(topEmojis(reactionCounts, 16))}
      </div>`;
    return { title: 'آمار', html };
  }

  // =====================================================================
  //  مسیریابی و رابط کاربری
  // =====================================================================

  const $ = (id) => document.getElementById(id);

  function parseHash() {
    const hash = location.hash.slice(1);
    const [path, queryString] = splitOnce(hash || '/', '?');
    const parts = path.split('/').filter(Boolean).map((part) => {
      try {
        return decodeURIComponent(part);
      } catch (error) {
        return part;
      }
    });
    return { parts, query: new URLSearchParams(queryString || '') };
  }

  function render() {
    const { parts, query } = parseHash();
    const section = parts[0] || 'home';
    let view = null;
    try {
      switch (section) {
        case 'home':
          view = viewHome();
          break;
        case 'wiki':
          view = parts[1] ? viewArticle(parts.slice(1).join('/')) : viewArticles();
          break;
        case 'articles':
          view = viewArticles();
          break;
        case 'tag':
          view = viewTag(parts[1] || '');
          break;
        case 'chat':
          if (!parts[1] && data.days.length) {
            location.replace(`#/chat/${data.days[0].key}`);
            return;
          }
          view = viewChat(parts[1], query);
          break;
        case 'gallery':
          view = viewGallery();
          break;
        case 'search':
          view = viewSearch(query.get('q'));
          break;
        case 'stats':
          view = viewStats();
          break;
        case 'random':
          goRandom();
          return;
        default:
          view = { title: 'پیدا نشد', html: '<div class="card"><h1 class="page-title">این صفحه پیدا نشد</h1><p><a href="#/">بازگشت به صفحه‌ی اصلی ←</a></p></div>' };
      }
    } catch (error) {
      console.error(error);
      view = { title: 'خطا', html: `<div class="card"><h1 class="page-title">خطا در نمایش صفحه</h1><pre>${escapeHtml(error.stack || error.message)}</pre></div>` };
    }

    if (mediaObserver) mediaObserver.disconnect();
    const main = $('main');
    main.innerHTML = view.html;
    document.title = `${view.title} — ${data.config.title}`;
    for (const link of document.querySelectorAll('[data-nav]')) {
      link.classList.toggle('active', link.dataset.nav === (section === 'wiki' ? 'articles' : section));
    }
    $('search-input').value = section === 'search' ? query.get('q') || '' : '';
    setMenu(false);
    hydrateMedia(main);
    if (view.after) view.after();
    else window.scrollTo(0, 0);
  }

  function goRandom() {
    if (data.articles.length) {
      const article = data.articles[Math.floor(Math.random() * data.articles.length)];
      location.replace(`#/wiki/${encodeURIComponent(article.slug)}`);
      return;
    }
    const message = pickRandomMessage();
    location.replace(message ? messageHref(message) : '#/');
  }

  function setMenu(open) {
    $('sidebar').classList.toggle('open', open);
    $('backdrop').classList.toggle('open', open);
    document.body.classList.toggle('menu-open', open);
    $('menu-toggle').setAttribute('aria-expanded', String(open));
  }

  function openLightbox(img) {
    if (!img.src) return;
    $('lb-img').src = img.src;
    $('lb-caption').textContent = img.dataset.caption || '';
    const link = $('lb-link');
    link.hidden = !img.dataset.href;
    if (img.dataset.href) link.href = img.dataset.href;
    $('lightbox').hidden = false;
  }

  function closeLightbox() {
    $('lightbox').hidden = true;
    $('lb-img').removeAttribute('src');
  }

  function applyTheme(theme) {
    if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
    else delete document.documentElement.dataset.theme;
  }

  function currentTheme() {
    const explicit = document.documentElement.dataset.theme;
    if (explicit) return explicit;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function bindAppEvents() {
    const main = $('main');

    main.addEventListener('click', (event) => {
      const scrollLink = event.target.closest('[data-scroll]');
      if (scrollLink) {
        event.preventDefault();
        const target = document.getElementById(scrollLink.dataset.scroll);
        if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
        return;
      }
      const zoom = event.target.closest('img[data-zoom]');
      if (zoom) {
        event.preventDefault();
        openLightbox(zoom);
        return;
      }
      const action = event.target.closest('[data-action]');
      if (action && action.dataset.action === 'another-quote') {
        const box = $('random-quote');
        if (box) box.innerHTML = renderQuote(pickRandomMessage());
      }
    });

    main.addEventListener('change', (event) => {
      if (event.target.matches('[data-day-select]')) location.hash = `#/chat/${event.target.value}`;
    });

    main.addEventListener('submit', (event) => {
      if (!event.target.matches('[data-search-form]')) return;
      event.preventDefault();
      const value = event.target.elements.q.value.trim();
      location.hash = `#/search?q=${encodeURIComponent(value)}`;
    });

    $('search-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const value = $('search-input').value.trim();
      if (value) location.hash = `#/search?q=${encodeURIComponent(value)}`;
    });

    $('menu-toggle').addEventListener('click', () => setMenu(!$('sidebar').classList.contains('open')));
    $('backdrop').addEventListener('click', () => setMenu(false));
    // زدن یک پیوند منو همیشه منو را می‌بندد، حتی اگر همان صفحه‌ی فعلی باشد
    $('sidebar').addEventListener('click', (event) => {
      if (event.target.closest('a')) setMenu(false);
    });

    $('theme-toggle').addEventListener('click', () => {
      const next = currentTheme() === 'dark' ? 'light' : 'dark';
      applyTheme(next);
      try {
        localStorage.setItem(THEME_KEY, next);
      } catch (error) {
        // ذخیره‌سازی در دسترس نیست
      }
    });

    $('lock-button').addEventListener('click', () => {
      forgetKey();
      location.hash = '';
      location.reload();
    });

    $('lightbox').addEventListener('click', (event) => {
      if (event.target.id === 'lb-img' || event.target.id === 'lb-link') {
        if (event.target.id === 'lb-link') closeLightbox();
        return;
      }
      closeLightbox();
    });

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !$('lightbox').hidden) {
        closeLightbox();
        return;
      }
      if (event.key === 'Escape' && $('sidebar').classList.contains('open')) {
        setMenu(false);
        return;
      }
      const typing = /^(input|textarea|select)$/i.test(event.target.tagName);
      if (event.key === '/' && !typing && !event.ctrlKey && !event.metaKey) {
        event.preventDefault();
        $('search-input').focus();
      }
    });

    window.addEventListener('hashchange', render);
  }

  function showScreen(id) {
    for (const screen of ['boot', 'lock', 'app', 'fatal']) $(screen).hidden = screen !== id;
  }

  function showFatal(message) {
    $('fatal-text').textContent = message;
    showScreen('fatal');
  }

  function start(payload, key) {
    state.key = key;
    state.payload = payload;
    data = buildData(payload, state.meta.mode);

    $('brand-title').textContent = data.config.title;
    $('brand-tagline').textContent = data.config.tagline;
    $('sidebar-people').innerHTML = data.people.map((person) => personBadge(person.key)).join('');
    const built = data.builtAt ? new Date(data.builtAt) : null;
    $('sidebar-foot').innerHTML =
      (built && !Number.isNaN(built.getTime()) ? `آخرین به‌روزرسانی:<br>${escapeHtml(fullDateFormatter.format(built))}` : '') +
      (data.mode === 'dev' ? '<br><b>حالت توسعه (بدون رمز)</b>' : '');
    if (data.mode !== 'dev') $('lock-button').hidden = false;
    else $('lock-button').hidden = true;

    bindAppEvents();
    showScreen('app');
    render();
  }

  // ---------- کلید ذخیره‌شده ----------

  function readStoredKey() {
    const salt = state.meta.kdf && state.meta.kdf.salt;
    for (const storage of [sessionStorage, localStorage]) {
      try {
        const saved = JSON.parse(storage.getItem(storage === sessionStorage ? SESSION_KEY : REMEMBER_KEY) || 'null');
        if (saved && saved.salt === salt && saved.key) return saved.key;
      } catch (error) {
        // مقدار خراب یا ذخیره‌سازی مسدود
      }
    }
    return null;
  }

  function storeKey(rawKey, remember) {
    const value = JSON.stringify({ salt: state.meta.kdf.salt, key: rawKey });
    try {
      sessionStorage.setItem(SESSION_KEY, value);
      if (remember) localStorage.setItem(REMEMBER_KEY, value);
      else localStorage.removeItem(REMEMBER_KEY);
    } catch (error) {
      // ذخیره‌سازی در دسترس نیست؛ فقط برای همین بار باز می‌شود
    }
  }

  function forgetKey() {
    try {
      sessionStorage.removeItem(SESSION_KEY);
      localStorage.removeItem(REMEMBER_KEY);
    } catch (error) {
      // چیزی برای پاک کردن نیست
    }
  }

  // ---------- بارگذاری ----------

  async function fetchOk(url, kind) {
    const response = await fetch(url, { cache: 'no-cache' });
    if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
    return kind === 'json' ? response.json() : response.arrayBuffer();
  }

  function encryptedPayload() {
    if (!state.encrypted) {
      state.encrypted = fetchOk(state.meta.payload || 'data.bin', 'buffer').catch((error) => {
        state.encrypted = null;
        throw error;
      });
    }
    return state.encrypted;
  }

  function showLock() {
    if (state.meta.title) $('lock-title').textContent = state.meta.title;
    if (state.meta.hint) {
      $('lock-hint').textContent = `راهنما: ${state.meta.hint}`;
      $('lock-hint').hidden = false;
    }
    showScreen('lock');
    $('password').focus();
    encryptedPayload().catch(() => {});

    $('lock-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const password = $('password').value;
      const message = $('lock-message');
      const button = $('unlock');
      if (!password.trim()) {
        message.className = 'lock-message';
        message.textContent = 'رمز را بنویس.';
        return;
      }
      button.disabled = true;
      message.className = 'lock-message info';
      message.textContent = 'در حال باز کردن قفل…';
      try {
        const key = await deriveKey(password, state.meta.kdf);
        const payload = await decryptPayload(key, await encryptedPayload());
        storeKey(await exportRawKey(key), $('remember').checked);
        $('password').value = '';
        message.textContent = '';
        start(payload, key);
      } catch (error) {
        console.warn(error);
        message.className = 'lock-message';
        message.textContent = error.code === 'WRONG_PASSWORD'
          ? 'رمز اشتباه است.'
          : `باز نشد: ${error.message}`;
        const card = $('lock-form');
        card.classList.remove('shake');
        void card.offsetWidth;
        card.classList.add('shake');
        $('password').select();
      } finally {
        button.disabled = false;
      }
    });
  }

  async function boot() {
    try {
      applyTheme(localStorage.getItem(THEME_KEY));
    } catch (error) {
      // ذخیره‌سازی مسدود است
    }

    try {
      state.meta = await fetchOk('meta.json', 'json');
    } catch (error) {
      showFatal(
        location.protocol === 'file:'
          ? 'کوثرپدیا را نمی‌شود با باز کردن مستقیم فایل دید. با «npm run dev» یا نسخه‌ی منتشرشده (https) بازش کن.'
          : `فایل meta.json خوانده نشد (${error.message}). اول سایت را بساز: npm run build`
      );
      return;
    }

    if (state.meta.mode === 'dev') {
      try {
        start(await fetchOk(state.meta.payload || 'payload.json', 'json'), null);
      } catch (error) {
        console.error(error);
        showFatal(`داده‌های حالت توسعه بار نشد: ${error.message}`);
      }
      return;
    }

    if (!window.crypto || !crypto.subtle || typeof DecompressionStream === 'undefined') {
      showFatal('این مرورگر رمزگشایی را پشتیبانی نمی‌کند (یا صفحه روی https باز نشده). با یک مرورگر به‌روز و نشانی https باز کن.');
      return;
    }
    if (!state.meta.kdf || !state.meta.kdf.salt) {
      showFatal('meta.json ناقص است: kdf.salt ندارد.');
      return;
    }

    const savedKey = readStoredKey();
    if (savedKey) {
      try {
        const key = await importRawKey(savedKey);
        start(await decryptPayload(key, await encryptedPayload()), key);
        return;
      } catch (error) {
        console.warn('کلید ذخیره‌شده دیگر معتبر نیست', error);
        forgetKey();
      }
    }
    showLock();
  }

  // برای آزمون‌های خودکار (Node) و اسکریپت‌ها
  globalThis.KowsarpediaCore = {
    normalizePassword,
    normalizeSearch,
    safeSlug,
    deriveKey,
    importRawKey,
    exportRawKey,
    decryptBytes,
    decryptPayload,
    gunzipText,
    renderMarkdown,
    renderMessageText,
    buildHighlighter,
    prepareArticle,
    buildData,
  };

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
    else boot();
  }
})();
