'use strict';
// Minimal safe Markdown renderer for haifeng-forum v2.
// Security model: everything is HTML-escaped FIRST, then a very small set of
// inline marks is applied with strict regexes. Links only allow http/https.
// Zero dependencies.

// Full escape (attribute-safe) - used for prose text.
const esc = (s) => String(s == null ? '' : s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

// Basic escape for code block content (text context inside <pre><code>):
// only & < > need escaping, quotes stay real so the highlighter can see them.
const escCode = (s) => String(s == null ? '' : s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

const KEYWORDS = [
  'const', 'let', 'var', 'function', 'return', 'if', 'else', 'for', 'while',
  'do', 'switch', 'case', 'break', 'continue', 'class', 'extends', 'new',
  'import', 'export', 'from', 'default', 'async', 'await', 'try', 'catch',
  'finally', 'throw', 'typeof', 'instanceof', 'this', 'super', 'yield',
  'static', 'get', 'set', 'of', 'in', 'delete', 'void', 'null', 'undefined',
  'true', 'false', 'def', 'lambda', 'pass', 'elif', 'print', 'None', 'True',
  'False', 'self', 'public', 'private', 'protected', 'struct', 'impl', 'fn',
  'match', 'use', 'pub', 'package', 'type', 'interface', 'enum',
];
const KW_RE = new RegExp(`\\b(${KEYWORDS.join('|')})\\b`, 'g');

// Very small tokenizer-based highlighter: strings, comments, numbers, keywords.
// Input is already escCode()-escaped (quotes are still real).
function highlight(src) {
  let out = '';
  const re = /(\/\/[^\n]*|(?<=^|\s)#[^\n]*|\/\*[\s\S]*?\*\/)|("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|(\b\d+(?:\.\d+)?\b)|([A-Za-z_$][\w$]*)/g;
  let last = 0;
  let m;
  while ((m = re.exec(src))) {
    out += src.slice(last, m.index);
    if (m[1]) out += `<span class="tok-com">${m[1]}</span>`;
    else if (m[2]) out += `<span class="tok-str">${m[2]}</span>`;
    else if (m[3]) out += `<span class="tok-num">${m[3]}</span>`;
    else {
      const w = m[4];
      if (KW_RE.test(w)) out += `<span class="tok-kw">${w}</span>`;
      else if (/^[A-Z]/.test(w)) out += `<span class="tok-type">${w}</span>`;
      else out += w;
      KW_RE.lastIndex = 0;
    }
    last = m.index + m[0].length;
  }
  out += src.slice(last);
  return out;
}

// Inline marks applied to escaped text. Input is fully escaped, so regex
// literals below operate on escaped characters (no raw < > " ' present).
function inline(text) {
  let s = text;
  const codes = [];
  // `inline code` first - protect its content from other rules.
  s = s.replace(/`([^`\n]+)`/g, (_, c) => {
    codes.push(c);
    return `\u0000CODE${codes.length - 1}\u0000`;
  });
  // [text](url) - url must start with http:// or https://. The input is
  // escaped, so raw < > " ' cannot appear (entities like &amp; may). We
  // deliberately exclude parentheses in URLs to keep matching unambiguous.
  s = s.replace(/\[([^\]\n]{1,200})\]\((https?:\/\/[^\s()<>"']{1,300})\)/g,
    (_, label, url) => {
      const href = url.replace(/&amp;/g, '&').replace(/"/g, '%22').replace(/'/g, '%27');
      return `<a href="${href}" rel="nofollow noopener" target="_blank">${label}</a>`;
    });
  s = s.replace(/\*\*([^*\n]{1,300})\*\*/g, '<strong>$1</strong>');
  s = s.replace(/\*([^*\n]{1,300})\*/g, '<em>$1</em>');
  s = s.replace(/\u0000CODE(\d+)\u0000/g, (_, i) => `<code>${codes[Number(i)]}</code>`);
  return s;
}

// Render markdown to HTML. Prose is paragraph-joined; fenced blocks become
// <pre><code> with optional naive syntax coloring.
function renderMarkdown(src) {
  const text = String(src == null ? '' : src).replace(/\r\n?/g, '\n');
  const parts = text.split(/```/);
  let html = '';
  for (let i = 0; i < parts.length; i++) {
    if (i % 2 === 1) {
      // Fenced code block. Drop an optional language tag on the first line.
      let code = parts[i].replace(/^[a-zA-Z0-9+#._-]*\n/, '');
      code = code.replace(/\n$/, '');
      html += `<pre><code>${highlight(escCode(code))}</code></pre>`;
    } else if (parts[i].trim()) {
      const paras = parts[i].split(/\n{2,}/).map((p) => p.trim()).filter(Boolean);
      for (const p of paras) {
        html += `<p>${p.split('\n').map((l) => inline(esc(l))).join('<br>')}</p>`;
      }
    }
  }
  return html;
}

module.exports = { esc, escCode, highlight, inline, renderMarkdown };
