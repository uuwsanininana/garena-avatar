// Build giao diện deploy từ index.src.html (bản nguồn dễ đọc).
// Sinh index.html (Worker nhúng, API_BASE rỗng) + pages/index.html
// (API_BASE trỏ Worker) + nhúng lại HTML_B64 vào worker.js.
// Bản deploy được minify và đổi tên biến/hàm nội bộ JS thành tên ngắn;
// id, class, chuỗi hiển thị và hành vi giữ nguyên. Không source map,
// không comment, không secret (chỉ placeholder sitekey Turnstile công
// khai "__TURNSTILE_SITEKEY__" để deploy.py điền khi bật).
// Chạy: node build.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const BASE = dirname(fileURLToPath(import.meta.url));
export const WORKER_API_BASE = "https://garena-avatar.grace-garena.workers.dev";

// Biến/hàm nội bộ được đổi tên trong bản deploy. Không gồm id/class,
// thuộc tính DOM, khóa JSON gửi backend (account, password,
// turnstile_token, main_b64...) hay tên thuộc tính đối tượng.
export const RENAME = [
  "$", "img", "scale", "baseScale", "ox", "oy", "captchaKey", "canvas", "ctx",
  "API_BASE_DEFAULT", "API_BASE", "TURNSTILE_SITEKEY", "turnstileToken",
  "turnstileWidgetId", "resetTurnstile", "initTurnstile", "logBuf", "pad2",
  "timeOfDay", "inferLevel", "logLine", "logSection", "logWorkerEntries",
  "sortedLogEntries", "formatLogBody", "logText", "escapeHtml", "logFileName",
  "downloadLogText", "currentLogText", "refreshLogView", "draw", "drag",
  "setZoom", "exportJPEG", "b64", "sizeTimer", "updateSizes",
  "setButtonBusy", "creds", "post", "handleCaptcha", "setLoggedIn",
  "body", "cont", "cx", "cy",
  "err", "head", "input", "lines", "main", "ms",
  "out", "res", "script", "sections", "t0", "ta", "text", "tn",
  "url", "current", "data", "token", "msg", "level", "title",
  "entries", "btn", "busy", "busyLabel", "path", "on", "size",
  "quality", "show", "makeCanvas", "renderCrop", "sharpenAmountFor",
  "unsharpMask", "ratio", "isThumb", "amount", "threshold", "applied",
  "rendered", "imageData", "srcData", "tmpData", "blurData", "detail",
  "factor", "firstDim", "curCanvas", "nextCanvas", "nextDim", "sx", "sy",
  "sw", "dim", "samples", "diff", "ad", "ch", "syncThemeButton", "dark", "next",
  "savedCreds",
];
function shortName(i) {
  const abc = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let n = i, s = "";
  do { s = abc[n % abc.length] + s; n = Math.floor(n / abc.length) - 1; } while (n >= 0);
  return "_" + s;
}
export const NAME_MAP = Object.fromEntries(RENAME.map((n, i) => [n, shortName(i)]));

// --- Tokenizer JS tối thiểu: đủ cho script giao diện (string, template
// literal lồng nhau, regex, comment). Bỏ comment, đổi tên định danh nội
// bộ (trừ thuộc tính sau dấu chấm và khóa đối tượng trước dấu hai chấm),
// rồi ghép token với khoảng trắng tối thiểu cần thiết.
function tokenize(src) {
  const toks = [];
  let i = 0;
  const isIdStart = (c) => /[A-Za-z_$]/.test(c);
  const isId = (c) => /[A-Za-z0-9_$]/.test(c);
  const prevSignificant = () => toks[toks.length - 1];
  const regexAllowed = () => {
    const p = prevSignificant();
    if (!p) return true;
    if (p.type === "id") return ["return", "typeof", "case", "in", "of", "new",
      "delete", "void", "instanceof", "else", "do"].includes(p.value);
    if (p.type === "num" || p.type === "str" || p.type === "tpl" || p.type === "regex")
      return false;
    return !([")", "]", "}", "++", "--"].includes(p.value));
  };
  while (i < src.length) {
    const c = src[i], c2 = src[i + 1] || "";
    if (/\s/.test(c)) { i++; continue; }
    if (c === "/" && c2 === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (c === "/" && c2 === "*") {
      const end = src.indexOf("*/", i + 2);
      i = end < 0 ? src.length : end + 2; continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < src.length && src[j] !== c) { if (src[j] === "\\") j++; j++; }
      toks.push({ type: "str", value: src.slice(i, j + 1) }); i = j + 1; continue;
    }
    if (c === "`") {
      let j = i + 1, depth = 0;
      while (j < src.length) {
        if (src[j] === "\\") { j += 2; continue; }
        if (depth === 0 && src[j] === "`") { j++; break; }
        if (src[j] === "$" && src[j + 1] === "{") { depth++; j += 2; continue; }
        if (depth > 0 && src[j] === "{") depth++;
        else if (depth > 0 && src[j] === "}") depth--;
        else if (depth > 0 && (src[j] === '"' || src[j] === "'" || src[j] === "`")) {
          const q = src[j]; j++;
          while (j < src.length && src[j] !== q) { if (src[j] === "\\") j++; j++; }
        }
        j++;
      }
      toks.push({ type: "tpl", value: src.slice(i, j) }); i = j; continue;
    }
    if (c === "/" && regexAllowed()) {
      let j = i + 1, inClass = false;
      while (j < src.length) {
        if (src[j] === "\\") { j += 2; continue; }
        if (src[j] === "[") inClass = true;
        else if (src[j] === "]") inClass = false;
        else if (src[j] === "/" && !inClass) { j++; break; }
        else if (src[j] === "\n") break;
        j++;
      }
      while (j < src.length && /[a-z]/i.test(src[j])) j++;
      toks.push({ type: "regex", value: src.slice(i, j) }); i = j; continue;
    }
    if (/[0-9]/.test(c) || (c === "." && /[0-9]/.test(c2))) {
      let j = i;
      while (j < src.length && /[0-9a-fA-FxXoObBeE._]/.test(src[j])) {
        if ((src[j] === "e" || src[j] === "E") && /[+-]/.test(src[j + 1] || "")) j++;
        j++;
      }
      toks.push({ type: "num", value: src.slice(i, j) }); i = j; continue;
    }
    if (isIdStart(c)) {
      let j = i;
      while (j < src.length && isId(src[j])) j++;
      toks.push({ type: "id", value: src.slice(i, j) }); i = j; continue;
    }
    const three = src.slice(i, i + 3), two = src.slice(i, i + 2);
    if (["===", "!==", "...", "**=", "<<=", ">>=", "&&=", "||=", "??="].includes(three)) {
      toks.push({ type: "punct", value: three }); i += 3; continue;
    }
    if (["==", "!=", "<=", ">=", "&&", "||", "??", "?.", "=>", "++", "--",
         "+=", "-=", "*=", "/=", "%=", "**", "<<", ">>"].includes(two)) {
      toks.push({ type: "punct", value: two }); i += 2; continue;
    }
    toks.push({ type: "punct", value: c }); i++;
  }
  return toks;
}
function minifyTemplate(tpl) {
  // Đổi tên/minify bên trong ${...}, giữ nguyên phần chữ.
  let out = "", i = 0;
  while (i < tpl.length) {
    const at = tpl.indexOf("${", i);
    if (at < 0) { out += tpl.slice(i); break; }
    out += tpl.slice(i, at + 2);
    let j = at + 2, depth = 1;
    while (j < tpl.length && depth > 0) {
      const c = tpl[j];
      if (c === '"' || c === "'" || c === "`") {
        j++;
        while (j < tpl.length && tpl[j] !== c) { if (tpl[j] === "\\") j++; j++; }
      } else if (c === "{") depth++;
      else if (c === "}") { depth--; if (!depth) break; }
      j++;
    }
    out += minifyJs(tpl.slice(at + 2, j)) + "}";
    i = j + 1;
  }
  return out;
}
export function minifyJs(src) {
  const toks = tokenize(src);
  const wordLike = (t) => t && ["id", "num", "str", "tpl", "regex"].includes(t.type);
  let out = "";
  for (let k = 0; k < toks.length; k++) {
    const t = toks[k], prev = toks[k - 1], next = toks[k + 1];
    let v = t.value;
    if (t.type === "tpl") v = minifyTemplate(v);
    if (t.type === "id" && NAME_MAP[v]) {
      const isProperty = prev && (prev.value === "." || prev.value === "?.");
      const isObjectKey = next && next.value === ":" &&
        prev && ["{", ",", ";"].includes(prev.value);
      if (!isProperty && !isObjectKey) v = NAME_MAP[v];
    }
    if (out) {
      const needSpace =
        (wordLike(prev) && wordLike(t)) ||
        (prev.value.endsWith("+") && v.startsWith("+")) ||
        (prev.value.endsWith("-") && v.startsWith("-")) ||
        (prev.value.endsWith("/") && (v.startsWith("/") || v.startsWith("*")));
      if (needSpace) out += " ";
    }
    out += v;
  }
  return out;
}
export function minifyCss(src) {
  // Bảo vệ calc(): CSS bắt buộc khoảng trắng quanh + và - trong calc.
  const calcs = [];
  const protectedSrc = src.replace(/calc\([^)]*\)/g, (m) => {
    calcs.push(m.replace(/\s+/g, " "));
    return `\u0000${calcs.length - 1}\u0000`;
  });
  return protectedSrc
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\s+/g, " ")
    .replace(/\s*([{}:;,>~+])\s*/g, "$1")
    .replace(/;}/g, "}")
    .replace(/:\s+/g, ":")
    .replace(/\u0000(\d+)\u0000/g, (_, i) => calcs[Number(i)])
    .trim();
}
export function minifyHtml(src) {
  let html = src.replace(/<!--[\s\S]*?-->/g, "");
  html = html.replace(/<style>([\s\S]*?)<\/style>/,
    (_, css) => `<style>${minifyCss(css)}</style>`);
  html = html.replace(/<script>([\s\S]*?)<\/script>/g,
    (_, js) => `<script>${minifyJs(js)}</script>`);
  // Ngoài style/script: gộp khoảng trắng, bỏ khoảng trắng giữa các thẻ.
  const parts = html.split(/(<style>[\s\S]*?<\/style>|<script>[\s\S]*?<\/script>)/);
  return parts.map((part) => {
    if (part.startsWith("<style>") || part.startsWith("<script>")) return part;
    return part.replace(/\s+/g, " ").replace(/>\s+</g, "><");
  }).join("").trim() + "\n";
}
export function buildHtml(apiBase) {
  const src = readFileSync(join(BASE, "index.src.html"), "utf8")
    .replace('"__API_BASE_DEFAULT__"', JSON.stringify(apiBase));
  const out = minifyHtml(src);
  for (const bad of ["sourceMappingURL", "ACCESS_CODE", "TURNSTILE_SECRET",
                     ".turnstile.env", "/home/", "workspace/", "<!--"])
    if (out.includes(bad)) throw new Error(`Bản deploy chứa nội dung cấm: ${bad}`);
  if (/\/\*|\/\//.test([...out.matchAll(/<script>([\s\S]*?)<\/script>/g)]
        .map((m) => m[1]).join("\n")
        .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, "")))
    throw new Error("Bản deploy còn comment JS");
  return out;
}
export function embedWorkerHtml(workerSrc, html) {
  const b64 = Buffer.from(html, "utf8").toString("base64");
  const lines = workerSrc.split("\n");
  const start = lines.findIndex((l) => l.startsWith("const HTML_B64"));
  if (start < 0) throw new Error("Không thấy HTML_B64 trong worker.js");
  let end = start;
  while (!lines[end].trimEnd().endsWith('";')) end++;
  lines.splice(start, end - start + 1, `const HTML_B64 = "${b64}";`);
  return lines.join("\n");
}
export function build() {
  const indexHtml = buildHtml("");
  const pagesHtml = buildHtml(WORKER_API_BASE);
  writeFileSync(join(BASE, "index.html"), indexHtml);
  writeFileSync(join(BASE, "pages/index.html"), pagesHtml);
  const workerPath = join(BASE, "worker.js");
  writeFileSync(workerPath,
    embedWorkerHtml(readFileSync(workerPath, "utf8"), indexHtml));
  return { indexHtml, pagesHtml };
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { indexHtml, pagesHtml } = build();
  console.log(`build xong: index.html ${indexHtml.length} byte, ` +
    `pages/index.html ${pagesHtml.length} byte (đã minify, không comment/secret)`);
}
