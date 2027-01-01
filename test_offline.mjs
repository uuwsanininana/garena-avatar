// Test offline cho worker.js — không kết nối Garena/Cloudflare.
// Chạy: node test_offline.mjs
import assert from "node:assert";
import { readFileSync } from "node:fs";
import worker, {
  xteaEncryptBlock, xteaDecryptBlock, cbcEncrypt, cbcDecrypt,
  md5Hex, pbUint, pbBytes, pbParse, buildPacket, parsePacket,
  uploadFilename, buildUploadForm, parseHttpResponse,
  parseHttpResponseBytes, isValidPreviewFile,
  httpExchange, httpPost, fetchPreview, httpResponseComplete,
  friendlyResultMessage, RESULT_MESSAGES, Logger,
  errorLogLine, uploadImages, avatarIdFromServerFilename, GarenaClient,
  SECURITY_HEADERS, RATE_LIMITS, checkIpRateLimit, checkAccountLock,
  recordLoginFailure, clearLoginFailures, verifyTurnstile, accountHash,
  isAuthFailure, parseGameProfile, fetchGameProfile,
} from "./worker.js";
import { NAME_MAP, RENAME, buildHtml } from "./build.mjs";
const M = NAME_MAP; // tên đã đổi trong bản deploy minify

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => new Uint8Array(Buffer.from(h, "hex"));

// XTEA block + CBC vector khớp xtea_reference.py
const key = unhex("000102030405060708090a0b0c0d0e0f");
assert.equal(xteaEncryptBlock(0x0123456789abcdefn, key), 0x75830f0cc67b3ec7n);
assert.equal(xteaDecryptBlock(0x75830f0cc67b3ec7n, key), 0x0123456789abcdefn);
const pt = new TextEncoder().encode("hello garena avatar");
const ct = cbcEncrypt(pt, key, 0x0123456789abcdefn);
assert.equal(hex(ct),
  "c73e7bc60c0f83758322a193bb2527bd4a45a56100a844c94fe52a8fb174d18e0c19c154b452131b");
assert.deepEqual(cbcDecrypt(ct, key), pt);
for (let n = 0; n <= 64; n++) {
  const data = new Uint8Array(Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff));
  const c = cbcEncrypt(data, key, 0x0123456789abcdefn);
  assert.equal(c.length, Math.floor((n + 24) / 8) * 8);
  assert.deepEqual(cbcDecrypt(c, key), data);
}
const bad = new Uint8Array(ct); bad[10] ^= 1;
assert.equal(cbcDecrypt(bad, key), null);
console.log("XTEA vector + roundtrip 0..64 + tamper: OK");

// MD5 vector chuẩn
assert.equal(md5Hex(""), "d41d8cd98f00b204e9800998ecf8427e");
assert.equal(md5Hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
assert.equal(md5Hex("The quick brown fox jumps over the lazy dog"),
             "9e107d9d372bb6826bd81d3542a419d6");
assert.equal(md5Hex(new Uint8Array(225810).fill(7)).length, 32);
console.log("MD5: OK");

// protobuf + framing
const body = new Uint8Array([...pbUint(1, 632284473), ...pbBytes(3, unhex("9f9aea9988b10e73e9d1bf7c9540e1b0"))]);
const fields = pbParse(body);
assert.equal(fields.get(1)[0], 632284473n);
assert.equal(hex(fields.get(3)[0]), "9f9aea9988b10e73e9d1bf7c9540e1b0");
const reqId = (4354n << 32n) | 12345n;
const [header, parsedBody] = parsePacket(buildPacket(295, body, reqId, 1798806240));
assert.equal(header.get(2)[0], reqId);
assert.equal(header.get(4)[0], 295n);
assert.equal(header.get(1)[0], BigInt((17 << 24) | 283));
assert.deepEqual(parsedBody, body);
console.log("Protobuf + framing/header: OK");

// upload form/filename khớp log thật 01/01/2027 (ảnh chính 225810, tn 66870)
assert.equal(uploadFilename("9f9aea9988b10e73e9d1bf7c9540e1b0", 225810),
             "9f9aea9988b10e73e9d1bf7c9540e1b000000000000372120000000000000000");
const form = buildUploadForm(632284473n, "TOKEN", "9f9aea9988b10e73e9d1bf7c9540e1b0",
                             225810, 66870, "Pixel 6");
assert.equal(form.chunknum, "8");
assert.equal(form.tn, "_tn");
assert.equal(form.type, "1");
console.log("Upload form/filename/chunknum: OK");

// HTTP response parse (content-length + chunked)
assert.deepEqual(
  parseHttpResponse('HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{"FileExist":0}extra'),
  [200, '{"FileExist":0}'.slice(0, 12)]);
const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
assert.deepEqual(parseHttpResponse(chunked), [200, "hello world"]);
console.log("HTTP response parse: OK");

// Preview: validation file id (chống SSRF/đường dẫn) + parse bytes nhị phân
assert.equal(isValidPreviewFile("9f9aea9988b10e73e9d1bf7c9540e1b004030100000372120000000002010000"), true);
assert.equal(isValidPreviewFile("abc_def-12345678"), true);
for (const badFile of ["", "short", "../etc/passwd", "a/b", "a b c d e f g h",
                       "x".repeat(129), "file.jpg", "a?b=1", null, 123])
  assert.equal(isValidPreviewFile(badFile), false, String(badFile));
const jpeg = new Uint8Array([0xff, 0xd8, 0xff, 0x00, 0x0d, 0x0a, 0xff, 0xd9]);
const rawImg = new Uint8Array([...new TextEncoder().encode(
  `HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: ${jpeg.length}\r\n\r\n`), ...jpeg]);
const [pStatus, pHeaders, pBody] = parseHttpResponseBytes(rawImg);
assert.equal(pStatus, 200);
assert.equal(pHeaders["content-type"], "image/jpeg");
assert.deepEqual(pBody, jpeg);
const rawChunkedImg = new Uint8Array([...new TextEncoder().encode(
  "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n"),
  ...jpeg.slice(0, 4), ...new TextEncoder().encode("\r\n4\r\n"),
  ...jpeg.slice(4), ...new TextEncoder().encode("\r\n0\r\n\r\n")]);
assert.deepEqual(parseHttpResponseBytes(rawChunkedImg)[2], jpeg);
console.log("Preview validation + HTTP bytes parse: OK");

// fetch handler: giao diện, status, CORS (không gọi Garena)
let res = await worker.fetch(new Request("https://x.workers.dev/"), {});
assert.equal(res.status, 200);
const page = await res.text();
assert.ok(page.includes("Garena Avatar Web"));
// UI công khai: header rút gọn tối đa — logo gradient + tên ngắn + một
// cụm mô tả ngắn; không badge thông số, không khối minh bạch 4 dòng,
// không khối hướng dẫn 3 bước riêng (tiêu đề card bước 1-2-3-4 giữ
// nguyên), footer nhỏ giữ nguyên; không thư viện/font ngoài.
assert.ok(page.includes('class="logo"') && page.includes("<h1>Garena Avatar</h1>"));
assert.ok(!page.includes("Avatar nét hơn, không vỡ."));
assert.ok(!page.includes("Trang độc lập, không liên kết với Garena."));
assert.ok(!page.includes("chỉ kiểm tra đăng nhập"));
assert.ok(page.includes("linear-gradient(145deg") && page.includes(".logo::after"));
for (const gone of ["Đổi avatar Garena nét hơn", "Tải ảnh lên trực tiếp ở chất lượng cao",
                    'class="badges"', 'class="badge', "Ảnh chính 960×960 · q95",
                    "Thumbnail 480×480 · q92", "Miễn phí · không cần cài app",
                    'class="trust"', "Không phải trang chính thức của Garena",
                    "Mật khẩu chỉ gửi tới Garena qua máy chủ trung gian",
                    "Chỉ đăng nhập tài khoản của chính bạn",
                    "rủi ro theo điều khoản Garena",
                    'class="howto"', "Hướng dẫn sử dụng",
                    "Nhập tài khoản Garena. Có thể bấm đăng nhập thử",
                    "Chọn ảnh, kéo để căn khung vuông",
                    "Bấm upload, chờ xác nhận rồi vào game"])
  assert.ok(!page.includes(gone), gone);
for (const kept of ['<span class="step">1</span>Đăng nhập Garena',
                    '<span class="step">2</span>Chọn &amp; căn ảnh vuông',
                    '<span class="step">3</span>Upload &amp; đổi avatar',
                    '<span class="step">4</span>Nhật ký'])
  assert.ok(page.includes(kept), kept);
assert.ok(!page.includes("<footer>"));
assert.ok(!page.includes("Nhật ký chẩn đoán do bạn tự xuất khi cần hỗ trợ"));
assert.ok(!/https?:\/\/[^"']+\.(css|woff2?)/.test(page), "không CSS/font ngoài");
assert.ok(!page.includes("fonts.googleapis") && !page.includes("<link"));
// Turnstile tùy chọn: sitekey mặc định rỗng = tắt, không tải script ngoài
// khi chưa cấu hình; có hằng số + logic render/reset/gửi token khi bật.
assert.ok(page.includes('"__TURNSTILE_SITEKEY__"'));
assert.ok(page.includes('id="turnstileBox" style="display:none"'));
assert.ok(page.includes(`if(!${M.TURNSTILE_SITEKEY})return;`));
assert.ok(page.includes("challenges.cloudflare.com/turnstile/v0/api.js?render=explicit"));
assert.ok(page.includes(`turnstile_token:${M.turnstileToken}`));
assert.ok(page.includes(`function ${M.resetTurnstile}()`) && page.includes(`${M.initTurnstile}();`));
// Hiện/ẩn mật khẩu + trạng thái nút đang chạy + responsive mobile
assert.ok(page.includes('id="btnTogglePassword"') && page.includes("aria-pressed"));
assert.ok(page.includes(`function ${M.setButtonBusy}(`) && page.includes("button.busy::after"));
assert.ok(page.includes(`${M.setButtonBusy}(${M.$}("btnLogin"),true,"Đang đăng nhập...")`));
assert.ok(page.includes(`${M.setButtonBusy}(${M.$}("btnUpload"),true,"Đang upload...")`));
assert.ok(page.includes("@media (max-width:700px)") && page.includes("grid-template-columns:1fr"));
assert.ok(page.includes('for="account"') && page.includes('for="password"')
          && page.includes('for="file"'));
// Đã bỏ mã truy cập: không ô nhập, không header, không nhắc ACCESS_CODE
assert.ok(!page.includes("accessCode") && !page.includes("X-Access-Code")
          && !page.includes("ACCESS_CODE") && !page.includes("Mã truy cập"));
// Đã bỏ mục Cấu hình nâng cao: không ô host/port/model, frontend không gửi
assert.ok(!page.includes("Cấu hình nâng cao") && !page.includes('id="host"')
          && !page.includes('id="port"') && !page.includes('id="model"'));
// Giao diện mới: không khung log hiển thị ở trang chính, khung vuông.
// Nhật ký chỉ 1 nút "Xuất nhật ký"; bấm chuyển sang chế độ xem log ngay
// trong cùng trang/cùng tab (ẩn #mainView, hiện #logView), không mở tab mới.
assert.ok(!page.includes('id="log"'));
assert.ok(page.includes('id="btnExportLog">Xuất nhật ký</button>'));
assert.ok(!page.includes("btnDownloadLog") && !page.includes("btnCopyLog")
          && !page.includes("Tải nhật ký (.txt)") && !page.includes("Sao chép nhật ký"));
assert.ok(page.includes("garena-avatar-log-"));
assert.ok(!page.includes("window.open") && !page.includes("logPageHtml"));
assert.ok(page.includes('id="mainView"') && page.includes('id="logView" style="display:none"'));
assert.ok(page.includes('id="logPre"') && !page.includes('id="logMeta"'));
assert.ok(page.includes('id="btnLogBack">← Quay lại</button>'));
assert.ok(page.includes('id="btnLogDownload" class="primary">Tải .txt</button>'));
assert.ok(page.includes('id="btnLogCopy">Sao chép</button>'));
assert.ok(page.includes(`${M.$}("mainView").style.display="none"`));
assert.ok(page.includes(`${M.$}("logView").style.display="block"`));
assert.ok(page.includes(`${M.$}("logView").style.display="none"`));
assert.ok(page.includes(`${M.$}("mainView").style.display="block"`));
assert.ok(page.includes(`${M.escapeHtml}(${M.currentLogText})`));
assert.ok(page.includes(`${M.downloadLogText}(${M.currentLogText})`));
assert.ok(page.includes(`navigator.clipboard.writeText(${M.currentLogText})`));
// Log xuất ra không còn khối header/tóm tắt và không còn log ban đầu
// (thông tin thiết bị/trình duyệt đã bỏ hẳn).
for (const gone of ["Garena Avatar Web — nhật ký chẩn đoán\\n", "Xuất lúc:",
                    "Trang: ${", "API_BASE: ${", "User-Agent: ${", "Tóm tắt:",
                    `${M.logSection}("Mở trang")`, `${M.logSection}("Xuất nhật ký")`,
                    "Bấm Xuất nhật ký", "Bấm Quay lại", "Bấm Tải .txt",
                    "Bấm Sao chép", "setLastOp"])
  assert.ok(!page.includes(gone), gone);
for (const gone of ["initDeviceLog", "deviceLogLines", "Thiết bị/hệ điều hành",
                    "Trình duyệt:", "Màn hình:", "Múi giờ:", "{ device:"])
  assert.ok(!page.includes(gone), gone);
assert.ok(page.includes("Chưa có thao tác nào."));
// Log hành động chi tiết phía trình duyệt: chọn ảnh (tên/dung lượng/
// định dạng/kích thước gốc), xuất canvas (kích thước/quality/dung lượng/
// zoom/offset). Vẫn
// không dòng POST bắt đầu/kết quả trùng log Worker, không URL dài/stack.
for (const gone of ["bắt đầu`", "ký tự phản hồi", "kết quả: ok=",
                    "e && e.stack", "Tải ảnh xem trước qua Worker proxy",
                    "lỗi phía trình duyệt", "xong sau ${",
                    "Ảnh gốc tải xong", "Preview OK", "Blob preview",
                    "đã hiện ảnh captcha", "ẩn nút Đăng xuất"])
  assert.ok(!page.includes(gone), gone);
for (const kept of ["Chọn ảnh: ${f.name}, ${f.size} byte, định dạng",
                    `Ảnh gốc: \${${M.img}.naturalWidth}×\${${M.img}.naturalHeight}px, \${f.size} byte`,
                    "Ảnh xuất từ canvas: chính", `zoom=\${${M.scale}.toFixed(3)}`,
                    `offset crop=(\${Math.round(${M.ox})}, \${Math.round(${M.oy})})`,
                    "Đăng xuất thành công",
                    `POST \${${M.path}} thất bại:`])
  assert.ok(page.includes(kept), kept);
// Log hành động chi tiết phía Worker (đọc source, bỏ qua HTML_B64):
// từng lệnh kèm mã + result, form tóm tắt, phản hồi xin upload, từng
// chunk, FileName; vẫn không nhận request/origin, tạo socket, dòng gửi
// lệnh trùng kết quả, req_id/body-wire, URL dài, chẩn đoán dài.
{
  const src = readFileSync(new URL("./worker.js", import.meta.url), "utf8")
    .replace(/const HTML_B64 = "[^"]*";/, "");
  for (const gone of ["Nhận ${request.method}", "origin=${",
                      "Đã tạo socket TCP",
                      "Gửi LoginPrepare", "Gửi Login (", "Xin session_token",
                      "chốt avatar UserInfoUpdate", "Xin upload: form=",
                      "Phản hồi xin upload", "MD5 ảnh chính",
                      "URL avatar dự đoán",
                      "Chẩn đoán HTTP", "Dry-run hoàn tất",
                      "Đăng nhập mới trong cùng request",
                      "req_id=${", "wire ${", "body ${body.length} byte",
                      "Xử lý ${url.pathname}", "Server yêu cầu captcha. Hãy"])
    assert.ok(!src.includes(gone), gone);
  for (const kept of ["LoginPrepare (256) thành công: result=0 (SUCCESS)",
                      "Login (257) thành công: result=0 (SUCCESS), uid=",
                      "session_token (278) thành công: result=0 (SUCCESS)",
                      "UserInfoUpdate (295) thành công: result=0 (SUCCESS)",
                      "Upload form: type=${form.type}, from=${form.from}",
                      "token=***", "Upload request: HTTP ${status}, fileExist=",
                      "Upload thành công: file đã tồn tại trên server",
                      "Upload thành công: ${totalChunks} chunk",
                      "Upload chunk ${chunkId + 1}/${totalChunks}",
                      "thử lại ${i + 1}/${attempts}"])
    assert.ok(src.includes(kept), kept);
}
assert.ok(!page.includes("#cropWrap::after"));
assert.ok(page.includes("#cropWrap{position:relative;") && page.includes("border-radius:0"));
assert.ok(!page.includes("/api/preview?file=")); // không còn avatar/thông tin tài khoản
assert.ok(!page.includes('id="result"') && !page.includes("previewBox"));
assert.ok(!page.includes("avatar_id server xác nhận") && !page.includes("URL avatar gốc"));
assert.ok(page.includes("Thành công") && !page.includes("Đã đổi xong"));
// Dark mode: toggle ở header, biến theme tối, script chống nhấp nháy ở head
assert.ok(page.includes('id="btnTheme"'));
assert.ok(page.indexOf('id="btnTheme"') < page.indexOf("Đăng nhập Garena"));
assert.ok(page.includes("html[data-theme=dark]") && page.includes("color-scheme:dark"));
assert.ok(page.includes("prefers-color-scheme: dark") && page.includes('localStorage.getItem("theme")'));
assert.ok(page.indexOf("dataset.theme") < page.indexOf("<style>") || page.indexOf("dataset.theme") < page.indexOf("Garena Avatar</h1>"));
assert.ok(page.includes('localStorage.setItem("theme"'));
// Nút Đăng xuất ẩn khi chưa đăng nhập, chỉ hiện sau login/upload OK,
// đăng xuất xong ẩn lại + xóa trạng thái hiển thị.
assert.ok(page.includes('id="btnLogout" style="display:none"'));
// Nút Đăng xuất nằm ở góc phải header (trước card đăng nhập), ghost nhỏ gọn,
// không full-width trên mobile.
assert.ok(page.indexOf('id="btnLogout"') < page.indexOf("Đăng nhập Garena"));
assert.ok(page.includes("#btnTheme{margin:0 0 0 auto;") && page.includes("#btnLogout{margin:0;"));
assert.ok(!page.includes("#btnLogin,#btnLogout"));
assert.ok(page.includes(`function ${M.setLoggedIn}(${M.on})`));
assert.ok(page.includes(`${M.setLoggedIn}(true)`));
assert.ok(!page.includes(`${M.res}.info`));
assert.ok(page.includes(`${M.setLoggedIn}(false)`));

// Sau đăng nhập: ẩn form + xóa mật khẩu khỏi DOM, creds giữ trong bộ
// nhớ JS cho upload; đăng xuất hiện lại form trống + xóa bộ nhớ.
{
  const srcPage = readFileSync(new URL("./index.src.html", import.meta.url), "utf8");
  assert.ok(page.includes('id="loginForm"'));
  assert.ok(page.indexOf('id="loginForm"') < page.indexOf('id="btnLogin"'));
  assert.ok(page.indexOf('id="btnLogin"') < page.indexOf('id="captchaBox"'));
  assert.ok(page.indexOf('id="btnLogin"') < page.indexOf('id="turnstileBox"'));
  assert.ok(page.includes(`${M.$}("loginForm").style.display="none"`));
  assert.ok(page.includes(`${M.$}("loginForm").style.display=""`));
  assert.ok(page.includes(`${M.$}("password").value=""`));
  assert.ok(page.includes(`let ${M.savedCreds}=null`));
  assert.ok(page.includes(
    `account:${M.savedCreds}?${M.savedCreds}.account:${M.$}("account").value`));
  assert.ok(page.includes(
    `password:${M.savedCreds}?${M.savedCreds}.password:${M.$}("password").value`));
  assert.ok(!/(?:localStorage|sessionStorage)\.setItem\("(?:account|password|creds)"/.test(srcPage),
    "không lưu creds vào storage");
  // Header mobile: tiêu đề 1 dòng, co gọn khi có nút theme + Đăng xuất
  assert.ok(page.includes("white-space:nowrap"));
  assert.ok(page.includes("h1{font-size:clamp(20px,5.6vw,25px)}"));
  assert.ok(page.includes("h1{font-size:19px}"));
  // Chạy thật creds/setLoggedIn trích từ bản nguồn với DOM giả
  const start = srcPage.indexOf("let savedCreds = null;");
  const end = srcPage.indexOf('$("btnLogin").onclick');
  assert.ok(start > 0 && end > start);
  const els = {};
  const mkEl = () => ({ style: {}, value: "", textContent: "", innerHTML: "",
    type: "password", attrs: {},
    setAttribute(k, v) { this.attrs[k] = v; } });
  for (const id of ["account", "password", "captcha", "captchaBox", "captchaImg",
                    "turnstileBox", "loginForm", "loginState", "btnLogout",
                    "btnTogglePassword", "gameProfile", "gameProfileCard"])
    els[id] = mkEl();
  let resets = 0;
  const api = new Function("$", "captchaKey", "turnstileToken",
    "TURNSTILE_SITEKEY", "resetTurnstile", "logWorkerEntries", "logLine",
    "API_BASE",
    srcPage.slice(start, end) + "; return { creds, setLoggedIn, renderGames };")(
    (id) => els[id], "", "", "", () => { resets++; }, () => {}, () => {}, "");
  // Chưa đăng nhập: upload thẳng lấy creds từ form như cũ
  els.account.value = "user@example.com"; els.password.value = "secret123";
  els.password.type = "text";
  assert.equal(api.creds().account, "user@example.com");
  assert.equal(api.creds().password, "secret123");
  // Đăng nhập thành công: form ẩn, DOM sạch, trạng thái gọn
  api.setLoggedIn(true);
  assert.equal(els.loginForm.style.display, "none");
  assert.equal(els.captchaBox.style.display, "none");
  assert.equal(els.turnstileBox.style.display, "none");
  assert.equal(els.account.value, "");
  assert.equal(els.password.value, "");
  assert.equal(els.password.type, "password");
  assert.ok(els.loginState.innerHTML.includes("Đăng nhập thành công"));
  assert.equal(els.btnLogout.style.display, "");
  // Upload sau đăng nhập vẫn có creds từ bộ nhớ
  assert.equal(api.creds().account, "user@example.com");
  assert.equal(api.creds().password, "secret123");
  assert.equal(api.creds().account_type, "auto");
  // Đăng xuất: form trống hiện lại, bộ nhớ bị xóa, Turnstile reset
  api.setLoggedIn(false);
  assert.equal(els.loginForm.style.display, "");
  assert.equal(els.account.value, "");
  assert.equal(els.password.value, "");
  assert.equal(els.loginState.textContent, "");
  assert.equal(els.btnLogout.style.display, "none");
  assert.equal(api.creds().account, "");
  assert.equal(api.creds().password, "");
  assert.ok(resets >= 1, "đăng xuất phải reset Turnstile");
  assert.equal(els.gameProfileCard.style.display, "none",
    "đăng xuất phải ẩn card Hồ sơ game");
  console.log("UX sau đăng nhập (ẩn form/xóa mật khẩu/creds bộ nhớ): OK");
}

// Responsive mobile/PC + bản deploy minify/obfuscate + nút hỗ trợ.
// Test chạy trên chính bản deploy Worker trả về (page) và pages/index.html.
{
  const pagesPage = readFileSync(new URL("./pages/index.html", import.meta.url), "utf8");
  const sourcePage = readFileSync(new URL("./index.src.html", import.meta.url), "utf8");
  for (const bp of ["@media (max-width:860px)", "@media (max-width:700px)",
                    "@media (max-width:430px)", "@media (max-width:380px)",
                    "@media (min-width:1100px)", "viewport-fit=cover",
                    "overflow-x:clip", "min-height:48px", "font-size:16px",
                    ".loginRow{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}",
                    ".cropRow{display:grid;grid-template-columns:minmax(320px,420px)",
                    "#cropWrap{position:relative;width:100%;max-width:420px;aspect-ratio:1",
                    "#turnstileWidget{transform:scale(.9)",
                    "calc(40px + env(safe-area-inset-bottom))",
                    "@media (prefers-reduced-motion:reduce)"])
    assert.ok(page.includes(bp), bp);
  // Nút hỗ trợ: đúng href, tab mới an toàn, icon SVG + tên nền tảng,
  // không hiện username dạng text (chỉ nằm trong href).
  for (const kept of ['href="https://t.me/uwalie" target="_blank" rel="noopener noreferrer" aria-label="Hỗ trợ qua Telegram"',
                      'href="https://instagram.com/uuwsa__" target="_blank" rel="noopener noreferrer" aria-label="Hỗ trợ qua Instagram"',
                      "<span>Telegram</span>", "<span>Instagram</span>", 'class="support"'])
    assert.ok(page.includes(kept), kept);
  const visibleText = page.replace(/<script>[\s\S]*?<\/script>/g, "")
    .replace(/<style>[\s\S]*?<\/style>/, "").replace(/<[^>]+>/g, " ");
  assert.ok(!visibleText.includes("uwalie") && !visibleText.includes("uuwsa__"),
    "không lộ username dạng text");
  // Đăng nhập luôn, không còn dry-run/thử trên giao diện/log.
  assert.ok(page.includes('id="btnLogin">Đăng nhập</button>'));
  assert.ok(!/dry-run|Đăng nhập thử/i.test(page));
  // Minify/obfuscate: không comment, không source map, không secret,
  // biến/hàm nội bộ đã đổi tên, bản deploy nhỏ hơn bản nguồn rõ rệt.
  for (const deployPage of [page, pagesPage]) {
    assert.ok(!deployPage.includes("<!--") && !deployPage.includes("sourceMappingURL"));
    assert.ok(!deployPage.includes("ACCESS_CODE") && !deployPage.includes("TURNSTILE_SECRET")
      && !deployPage.includes(".turnstile.env") && !deployPage.includes("/home/")
      && !deployPage.includes("workspace/"));
    const js = [...deployPage.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]).join("\n");
    assert.ok(!js.includes("/*") && !/(^|[^:])\/\//.test(
      js.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, "")),
      "không comment JS trong bản deploy");
    // Tên nội bộ đã đổi: không còn khai báo gốc, và tên đã đổi có mặt.
    // (Một số tên như canvas/img/file cũng là chữ trong chuỗi hiển thị
    // nên kiểm tra theo khai báo thay vì mọi lần xuất hiện.)
    for (const name of RENAME.filter((n) => n !== "$")) {
      assert.ok(!new RegExp(`\\b(?:const|let|var|function) ${name}\\b`).test(js),
        `tên nội bộ chưa đổi: ${name}`);
      assert.ok(new RegExp(`(?<![\\w$])${M[name]}(?![\\w$])`).test(js),
        `thiếu tên đã đổi của ${name}`);
    }
    assert.ok(!/\$\(/.test(js), "hàm $ chưa đổi tên");
    new Function(js); // cú pháp JS bản deploy hợp lệ
  }
  assert.ok(page.length < sourcePage.length * 0.85,
    `bản deploy ${page.length} phải nhỏ hơn nguồn ${sourcePage.length}`);
  assert.equal(buildHtml(""), page, "build tái tạo đúng bản deploy Worker");
  assert.equal(buildHtml("https://garena-avatar.grace-garena.workers.dev"), pagesPage,
    "build tái tạo đúng bản deploy Pages");
  // _headers cho Pages: CSP chặt + security headers, khớp Worker.
  const headers = readFileSync(new URL("./pages/_headers", import.meta.url), "utf8");
  for (const h of ["Content-Security-Policy:", "default-src 'none'",
                   "script-src 'unsafe-inline' https://challenges.cloudflare.com",
                   "connect-src 'self' https://garena-avatar.grace-garena.workers.dev",
                   "frame-ancestors 'none'", "X-Content-Type-Options: nosniff",
                   "Referrer-Policy: no-referrer", "X-Frame-Options: DENY",
                   "Permissions-Policy: camera=(), microphone=(), geolocation=()"])
    assert.ok(headers.includes(h), h);
  console.log("Responsive + minify/obfuscate + _headers + nút hỗ trợ: OK");
}
res = await worker.fetch(new Request("https://x.workers.dev/api/status"), {});
assert.deepEqual(await res.json(), { ok: true, logged_in: false, uid: null });
res = await worker.fetch(new Request("https://x.workers.dev/api/status",
  { headers: { Origin: "https://uuwsanininana.github.io" } }), {});
assert.equal(res.headers.get("Access-Control-Allow-Origin"),
             "https://uuwsanininana.github.io");
res = await worker.fetch(new Request("https://x.workers.dev/api/login",
  { method: "OPTIONS", headers: { Origin: "https://foo.github.io" } }), {});
assert.equal(res.status, 204);
// CORS cho Cloudflare Pages (kể cả preview deployment subdomain)
for (const origin of ["https://garena-avatar.pages.dev",
                      "https://abc123.garena-avatar.pages.dev"]) {
  res = await worker.fetch(new Request("https://x.workers.dev/api/status",
    { headers: { Origin: origin } }), {});
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), origin);
}
res = await worker.fetch(new Request("https://x.workers.dev/api/status",
  { headers: { Origin: "https://evilpages.dev" } }), {});
assert.equal(res.headers.get("Access-Control-Allow-Origin"), null);
// Preview: file không hợp lệ -> 400 (không chạm mạng)
res = await worker.fetch(new Request(
  "https://x.workers.dev/api/preview?file=" + encodeURIComponent("../secret")), {});
assert.equal(res.status, 400);
// Không còn mã truy cập: /api/* không trả 401 vì thiếu mã, kể cả khi
// env còn sót ACCESS_CODE từ bản deploy cũ.
res = await worker.fetch(new Request("https://x.workers.dev/api/status"),
                         { ACCESS_CODE: "secret123" });
assert.equal(res.status, 200);
assert.deepEqual(await res.json(), { ok: true, logged_in: false, uid: null });
console.log("Fetch handler (UI/status/CORS, không mã truy cập): OK");

// Thông báo lỗi đăng nhập thân thiện theo mã result (log vẫn có mã + tên)
for (const [code, needle] of [
  [101, "Tài khoản không tồn tại"], [3, "Sai tài khoản hoặc mật khẩu"],
  [103, "bị khóa"], [105, "captcha"], [158, "quốc gia"], [159, "địa chỉ IP"],
  [173, "bị cấm"], [174, "bị cấm"]]) {
  const msg = friendlyResultMessage(code, 257);
  assert.ok(msg.includes(needle), `${code}: ${msg}`);
  assert.ok(msg.includes(`result=${code}`), msg);
  assert.ok(RESULT_MESSAGES[code], String(code));
}
assert.ok(friendlyResultMessage(999, 257).includes("result=999"));
console.log("Thông báo lỗi đăng nhập theo mã result: OK");

// HTTP exchange qua socket giả: không half-close trước khi đọc, đọc nhiều
// mảnh, content-length + chunked, đóng sớm rỗng -> retry thành công.
function fakeSocket(fragments, state) {
  let i = 0;
  return {
    writable: { getWriter: () => ({
      write: async (data) => { state.written = (state.written || 0) + data.length;
          (state.writes ||= []).push(data); },
      close: async () => { state.writerClosed = true;
        if (!state.readDone) state.closedBeforeRead = true; },
      releaseLock: () => {},
    }) },
    readable: { getReader: () => ({
      read: async () => {
        if (state.writerClosed) state.closedBeforeRead = true;
        if (i < fragments.length)
          return { done: false, value: new TextEncoder().encode(fragments[i++]) };
        state.readDone = true;
        return { done: true, value: undefined };
      },
      releaseLock: () => {},
    }) },
    close: async () => { state.socketClosed = true; },
  };
}
const fakeLogger = () => { const lines = [];
  return { lines, log: (m) => lines.push(m),
           timed: (l, t0) => lines.push(`${l} (${Date.now()-t0}ms)`) }; };

// content-length, response chia nhiều mảnh (kể cả cắt giữa header)
{
  const state = {};
  const body = '{"FileExist":0,"RequestID":"abc"}';
  const raw = await httpExchange(
    () => fakeSocket(["HTTP/1.1 200 OK\r\nContent-Len", `gth: ${body.length}\r\n\r\n`,
                      body.slice(0, 5), body.slice(5)], state),
    "POST /upload HTTP/1.1\r\n\r\n", new TextEncoder().encode("x=1"),
    { logger: fakeLogger(), label: "POST /upload" });
  assert.equal(parseHttpResponse(new TextDecoder().decode(raw))[1], body);
  assert.ok(!state.closedBeforeRead, "writer không được đóng trước khi đọc xong");
  assert.ok(state.socketClosed);
}
// chunked chia mảnh, dừng khi đủ chunk 0 (không chờ done)
{
  const state = {};
  const raw = await httpExchange(
    () => fakeSocket(["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
                      "lo\r\n6\r\n world\r\n0\r\n", "\r\n"], state),
    "POST /upload HTTP/1.1\r\n\r\n", null, { label: "POST /upload" });
  assert.deepEqual(parseHttpResponse(new TextDecoder().decode(raw)), [200, "hello world"]);
  assert.ok(!state.closedBeforeRead);
  assert.equal(httpResponseComplete(new TextEncoder().encode(
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel")), false);
}
// đóng sớm rỗng (lỗi thật 01/01/2027) -> httpPost retry lần 2 thành công,
// log đúng 1 dòng retry ngắn, không chẩn đoán dài/URL/byte gửi-nhận
{
  const states = [{}, {}]; let call = 0;
  const logger = fakeLogger();
  const [status, text] = await httpPost(
    () => fakeSocket(call++ === 0 ? [] :
      ['HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}'], states[call - 1]),
    "/upload", new TextEncoder().encode("a=b"),
    "application/x-www-form-urlencoded", logger,
    { delays: [1, 1], label: "Upload chunk 1/8" });
  assert.equal(status, 200); assert.equal(text, "{}"); assert.equal(call, 2);
  assert.equal(logger.lines.length, 1, logger.lines.join("\n"));
  assert.equal(logger.lines[0],
    "Upload chunk 1/8: phản hồi thiếu header (0 byte), thử lại 2/3 sau 1ms");
  assert.ok(!logger.lines[0].includes("120 ký tự")
            && !logger.lines[0].includes("POST"));
}
// HTTP 5xx -> retry; ErrorCode nghiệp vụ -> không retry
{
  let call = 0; const logger = fakeLogger();
  const [status] = await httpPost(
    () => fakeSocket([call++ === 0
      ? "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\n\r\nbad"
      : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"], {}),
    "/upload", new Uint8Array([1]), "text/plain", logger,
    { delays: [1, 1], label: "Upload" });
  assert.equal(status, 200); assert.equal(call, 2);
  assert.deepEqual(logger.lines, ["Upload: HTTP 502, thử lại 2/3 sau 1ms"]);
  call = 0;
  const bizBody = '{"ErrorCode":123,"ErrorStr":"nope"}';
  const [bizStatus, bizText] = await httpPost(
    () => { call++; return fakeSocket(
      [`HTTP/1.1 500 Err\r\nContent-Length: ${bizBody.length}\r\n\r\n${bizBody}`], {}); },
    "/upload", new Uint8Array([1]), "text/plain", fakeLogger(), { delays: [1, 1] });
  assert.equal(bizStatus, 500); assert.equal(call, 1, "ErrorCode nghiệp vụ không retry");
  assert.ok(bizText.includes("ErrorCode"));
}
// hết 3 lần vẫn rỗng -> 2 dòng retry ngắn; lỗi cuối đủ thông tin cho
// đúng 1 dòng log lỗi (bước + lý do + số lần thử + thời lượng)
{
  let call = 0; const logger = fakeLogger();
  const err = await httpPost(
    () => { call++; return fakeSocket([], {}); },
    "/upload", new Uint8Array([1]), "text/plain", logger,
    { delays: [1, 1], label: "Upload chunk 3/8" }).catch((e) => e);
  assert.equal(call, 3);
  assert.ok(/nhận 0 byte/.test(err.message), err.message); // UI vẫn có chẩn đoán
  assert.deepEqual(logger.lines, [
    "Upload chunk 3/8: phản hồi thiếu header (0 byte), thử lại 2/3 sau 1ms",
    "Upload chunk 3/8: phản hồi thiếu header (0 byte), thử lại 3/3 sau 1ms",
  ]);
  assert.ok(/^Upload chunk 3\/8 thất bại: phản hồi thiếu header \(0 byte\), sau 3 lần thử \(\d+ms\)$/
    .test(errorLogLine(err)), errorLogLine(err));
}
// preview GET dùng cùng cơ chế: rỗng lần 1, JPEG lần 2
{
  let call = 0; const logger = fakeLogger();
  const jpegBytes = [0xff, 0xd8, 0xff, 0xd9];
  const [status, headers, body] = await fetchPreview(
    () => {
      call++;
      if (call === 1) return fakeSocket([], {});
      const head = `HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: 4\r\n\r\n`;
      const sock = fakeSocket([head], {});
      // chèn bytes JPEG sau header bằng fragment nhị phân
      const orig = sock.readable.getReader;
      sock.readable.getReader = () => { const r = orig(); let sent = false;
        return { read: async () => { const v = await r.read();
          if (v.done && !sent) { sent = true;
            return { done: false, value: new Uint8Array(jpegBytes) }; }
          return v; }, releaseLock: () => {} }; };
      return sock;
    }, "abcdef1234567890", logger, { delays: [1, 1] });
  assert.equal(status, 200); assert.equal(call, 2);
  assert.deepEqual([...body], jpegBytes);
  assert.deepEqual(logger.lines,
    ["preview: phản hồi thiếu header (0 byte), thử lại 2/3 sau 1ms"]);
}
console.log("HTTP exchange không half-close + retry ngắn gọn: OK");

// Upload log chi tiết: form tóm tắt (token redact), phản hồi xin upload,
// từng chunk (thứ tự/tổng, dung lượng, HTTP status, thời lượng), tổng
// kết kèm FileName server.
{
  const jsonRes = (obj) => {
    const body = JSON.stringify(obj);
    return [`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n${body}`];
  };
  // file đã tồn tại
  {
    const logger = new Logger();
    const [md5, filename] = await uploadImages(
      () => fakeSocket(jsonRes({ FileExist: 1, FileName: "abc123", RequestID: "r1" }), {}),
      123n, "TOKEN", new Uint8Array(1000).fill(7), new Uint8Array(0), "Pixel 6", logger);
    assert.equal(filename, "abc123"); assert.equal(md5.length, 32);
    assert.equal(logger.lines.length, 3, JSON.stringify(logger.lines));
    assert.ok(logger.lines[0].msg.startsWith(
      "Upload form: type=1, from=3, sender=recipient=123, filename MD5="),
      logger.lines[0].msg);
    assert.ok(logger.lines[0].msg.includes("chunksize=40960, chunknum=1")
              && logger.lines[0].msg.includes("app=4, os=1")
              && logger.lines[0].msg.includes("model=Pixel 6")
              && logger.lines[0].msg.includes("token=***")
              && !logger.lines[0].msg.includes("TOKEN"));
    assert.ok(/^Upload request: HTTP 200, fileExist=true, requestID=r1, FileName=abc123 \(\d+ms\)$/
      .test(logger.lines[1].msg), logger.lines[1].msg);
    assert.ok(/^Upload thành công: file đã tồn tại trên server, FileName=abc123, không cần gửi chunk \(\d+ms\)$/
      .test(logger.lines[2].msg), logger.lines[2].msg);
    assert.equal(logger.lines[2].level, "OK");
  }
  // upload thật: ảnh chính 90000 byte = 3 chunk, thumbnail 1000 = 1 chunk
  {
    const replies = [
      jsonRes({ FileExist: 0, RequestID: "r9" }),
      jsonRes({}), jsonRes({}), jsonRes({}),
      jsonRes({ FileName: "finalname" }),
    ];
    let call = 0;
    const logger = new Logger();
    const [, filename, requestId] = await uploadImages(
      () => fakeSocket(replies[call++], {}),
      123n, "TOKEN", new Uint8Array(90000).fill(7),
      new Uint8Array(1000).fill(9), "Pixel 6", logger);
    assert.equal(call, 5);
    assert.equal(filename, "finalname"); assert.equal(requestId, "r9");
    // form + request + 4 chunk + tổng kết
    assert.equal(logger.lines.length, 7, JSON.stringify(logger.lines));
    assert.ok(logger.lines[0].msg.includes("chunknum=4")
              && logger.lines[0].msg.includes("chính 90000 byte/3 chunk")
              && logger.lines[0].msg.includes("thumbnail 1000 byte/1 chunk")
              && logger.lines[0].msg.includes("tn=_tn"));
    assert.ok(/^Upload request: HTTP 200, fileExist=false, requestID=r9 \(\d+ms\)$/
      .test(logger.lines[1].msg), logger.lines[1].msg);
    const chunkLines = logger.lines.slice(2, 6).map((l) => l.msg);
    assert.ok(/^Upload chunk 1\/4 \(file\): 40960 byte, HTTP 200 \(\d+ms\)$/.test(chunkLines[0]), chunkLines[0]);
    assert.ok(/^Upload chunk 3\/4 \(file\): 8080 byte, HTTP 200 \(\d+ms\)$/.test(chunkLines[2]), chunkLines[2]);
    assert.ok(/^Upload chunk 4\/4 \(_tn\): 1000 byte, HTTP 200, FileName=finalname \(\d+ms\)$/
      .test(chunkLines[3]), chunkLines[3]);
    assert.ok(/^Upload thành công: 4 chunk, chính 90000 byte, thumbnail 1000 byte, FileName=finalname \(\d+ms\)$/
      .test(logger.lines[6].msg), logger.lines[6].msg);
  }
  console.log("Upload log chi tiết (form/request/chunk/FileName): OK");

  // ErrorCode=11 No Such Task ở chunk đầu (log thật 19:32 01/01/2027):
  // thử lại chunk rồi thành công; đồng thời ghim một IP node cho mọi
  // kết nối và multipart đúng định dạng app/local.
  {
    const err11 = () => {
      const body = JSON.stringify({ ErrorCode: 11, ErrorStr: "No Such Task" });
      return [`HTTP/1.1 500 Internal Server Error\r\nContent-Length: ${body.length}\r\n\r\n${body}`];
    };
    const replies = [
      jsonRes({ FileExist: 0, RequestID: "task-abc", TaskPending: 0 }),
      err11(), err11(),
      jsonRes({}), jsonRes({ FileName: "finalname11" }),
    ];
    let call = 0; const targets = []; const states = [];
    const logger = new Logger();
    const [, filename] = await uploadImages(
      (target) => { targets.push(target); const st = {}; states.push(st);
                    return fakeSocket(replies[call++], st); },
      123n, "TOKEN", new Uint8Array(50000).fill(7), new Uint8Array(0),
      "Pixel 6", logger,
      { pinHost: true, resolveUploadHost: async () => "203.0.113.9",
        noSuchTaskDelays: [1, 1], noSuchTaskTaskDelays: [1] });
    assert.equal(filename, "finalname11");
    assert.equal(call, 5);
    // mọi kết nối (xin task + chunk + retry) cùng một IP node đã ghim
    assert.ok(targets.every((t) => t.hostname === "203.0.113.9" && t.port === 80),
      JSON.stringify(targets));
    const msgs = logger.lines.map((l) => l.msg);
    assert.ok(msgs.some((m) => m.includes("Upload node: f.gxx.garenanow.com -> 203.0.113.9")), msgs.join(" | "));
    assert.ok(msgs.some((m) => m.includes("taskPending=0")), msgs.join(" | "));
    assert.equal(msgs.filter((m) => m.includes("ErrorCode=11 No Such Task, thử lại")).length, 2);
    assert.ok(msgs.some((m) => /Upload chunk 1\/2 \(file\): 40960 byte, HTTP 200, sau 3 lần thử/.test(m)), msgs.join(" | "));
    // multipart chunk: đúng URL, field, filename, content-type, boundary
    const chunkReq = Buffer.concat(states[1].writes.map((w) => Buffer.from(w))).toString("latin1");
    assert.ok(chunkReq.startsWith("POST /upload?requestID=task-abc&chunkID=0 HTTP/1.1\r\nHost: f.gxx.garenanow.com\r\n"), chunkReq.slice(0, 120));
    const bnd = /Content-Type: multipart\/form-data; boundary=(\S+)/.exec(chunkReq)[1];
    assert.ok(chunkReq.includes(`--${bnd}\r\nContent-Disposition: form-data; name="file"; filename="file"\r\nContent-Type: multipart/form-data\r\n\r\n`));
    assert.ok(chunkReq.endsWith(`\r\n--${bnd}--\r\n`));
  }
  // ErrorCode=11 dai dẳng: bỏ task, xin task mới, gửi lại từ đầu
  {
    const err11 = () => {
      const body = JSON.stringify({ ErrorCode: 11, ErrorStr: "No Such Task" });
      return [`HTTP/1.1 500 Internal Server Error\r\nContent-Length: ${body.length}\r\n\r\n${body}`];
    };
    const replies = [
      jsonRes({ FileExist: 0, RequestID: "task-1" }), err11(), // task 1: chunk lỗi 11 (không retry chunk)
      jsonRes({ FileExist: 0, RequestID: "task-2" }), jsonRes({ FileName: "ok2" }),
    ];
    let call = 0; const logger = new Logger();
    const [, filename, requestId] = await uploadImages(
      () => fakeSocket(replies[call++], {}),
      123n, "TOKEN", new Uint8Array(1000).fill(7), new Uint8Array(0),
      "Pixel 6", logger,
      { noSuchTaskDelays: [], noSuchTaskTaskDelays: [1] });
    assert.equal(filename, "ok2"); assert.equal(requestId, "task-2");
    assert.ok(logger.lines.some((l) => l.msg.includes("xin task mới 2/2")), JSON.stringify(logger.lines));
  }
  console.log("No Such Task: retry chunk + xin task mới + ghim node + multipart: OK");
}

// UserInfoUpdate (295): avatar_id = decodeHex(server FileName) 32 byte,
// không phải MD5 thô 16 byte (gửi 16 byte -> game hiện placeholder).
{
  const fileName =
    "e45b4a9f3cf4a8405a18d10d5424feeb040301000002e14e0000000002010032";
  const avatarId = avatarIdFromServerFilename(fileName);
  assert.equal(avatarId.length, 32);
  assert.equal(hex(avatarId), fileName);
  // FileName sai định dạng bị chặn trước khi gửi 295
  for (const bad of ["", "abc123", fileName.slice(0, 32),
                     fileName + "00", "z".repeat(64), null, undefined]) {
    assert.throws(() => avatarIdFromServerFilename(bad),
                  /FileName server không hợp lệ/);
  }
  // updateAvatar gửi đúng 32 byte đó trong field 3, reply avatar_id 64 hex
  const logger = new Logger();
  const client = new GarenaClient("mconnect.gxx.garenanow.com", 19000,
                                  logger, () => { throw new Error("no socket"); });
  client.uid = 632284473n;
  let sentReq = null;
  client.request = async (command, body) => {
    assert.equal(command, 295);
    sentReq = body;
    const basic = pbBytes(5, avatarId);
    const user = pbBytes(1, basic);
    return pbBytes(1, user);
  };
  const replyHex = await client.updateAvatar(fileName);
  assert.equal(replyHex, fileName);
  assert.equal(replyHex.length, 64);
  const sent = pbParse(sentReq);
  const sentAvatarId = sent.get(3)[0];
  assert.equal(sentAvatarId.length, 32);
  assert.equal(hex(sentAvatarId), fileName);
  assert.ok(logger.lines.some((l) =>
    /^UserInfoUpdate \(295\) thành công: result=0 \(SUCCESS\), avatar_id gửi 32 byte, reply 64 ký tự hex \(\d+ms\)$/
      .test(l.msg) && l.level === "OK"), JSON.stringify(logger.lines));
  // updateAvatar với FileName sai: ném lỗi, không gọi request 295
  let called = false;
  client.request = async () => { called = true; return new Uint8Array(0); };
  await assert.rejects(() => client.updateAvatar("abc123"),
                       /FileName server không hợp lệ \(cần 64 ký tự hex\): "abc123"/);
  assert.equal(called, false);
  console.log("UserInfoUpdate avatar_id = FileName 32 byte + validate: OK");
}

// Dòng log lỗi chuẩn: result + tên lỗi, HTTP status, số lần thử, thời lượng
{
  assert.equal(
    errorLogLine({ step: "Login (257)", result: 3, durationMs: 93 }),
    "Login (257) thất bại: result=3 (ERROR_AUTH) (93ms)");
  assert.equal(
    errorLogLine({ step: "LoginPrepare (256)", result: 105, durationMs: 120 }),
    "LoginPrepare (256) thất bại: result=105 (ERROR_CAPTCHA) (120ms)");
  assert.equal(
    errorLogLine({ step: "Upload chunk 3/8", logMsg: "HTTP 502",
                   httpStatus: 502, attempts: 3, durationMs: 1234 }),
    "Upload chunk 3/8 thất bại: HTTP 502, sau 3 lần thử (1234ms)");
  assert.equal(
    errorLogLine({ step: "Upload", logMsg: "ErrorCode=123 nope",
                   httpStatus: 500, durationMs: 50 }),
    "Upload thất bại: ErrorCode=123 nope, HTTP 500 (50ms)");
  assert.equal(errorLogLine({ message: "Thiếu tài khoản hoặc mật khẩu." }),
               "Thiếu tài khoản hoặc mật khẩu.");
  console.log("Dòng log lỗi chuẩn (result/HTTP/retry/thời lượng): OK");
}



// Định dạng nhật ký: [HH:MM:SS.mmm] [mức] nội dung, giờ địa phương,
// phân đoạn theo thao tác, không log ban đầu/header/tóm tắt, không
// trùng timestamp UTC; log hành động chi tiết từng bước.
{
  // Logger Worker: entry { t epoch, level, msg }, redact secret,
  // timed cho ra "Login thành công, uid=123 (93ms)"-style
  const lg = new Logger();
  lg.addSecret("matkhau123");
  lg.timed("LoginPrepare (256) thành công: result=0 (SUCCESS)", Date.now() - 120, "", "OK");
  lg.timed("Login (257) thành công: result=0 (SUCCESS), uid=123", Date.now() - 93, "", "OK");
  lg.log("thử matkhau123", "CẢNH BÁO");
  lg.log(errorLogLine({ step: "Login (257)", result: 3, durationMs: 93 }), "LỖI");
  assert.equal(lg.lines.length, 4);
  for (const e of lg.lines) {
    assert.equal(typeof e.t, "number");
    assert.ok(["INFO", "OK", "LỖI", "CẢNH BÁO"].includes(e.level));
    assert.ok(!e.msg.includes("matkhau123") && !/UTC/.test(e.msg));
  }
  assert.deepEqual(lg.lines.map((e) => e.level),
                   ["OK", "OK", "CẢNH BÁO", "LỖI"]);
  assert.ok(/^LoginPrepare \(256\) thành công: result=0 \(SUCCESS\) \(\d+ms\)$/.test(lg.lines[0].msg));
  assert.ok(/^Login \(257\) thành công: result=0 \(SUCCESS\), uid=123 \(\d+ms\)$/.test(lg.lines[1].msg));
  assert.ok(lg.lines[2].msg.includes("***"));

  // Trích khối log của frontend và chạy thật với stub location/navigator
  const start = page.indexOf(`const ${M.logBuf}=[];`);
  const end = page.indexOf(`function ${M.escapeHtml}(s){`);
  assert.ok(start > 0 && end > start);
  const src = page.slice(start, end);
  const api = new Function(M.API_BASE,
    src + `\nreturn {logLine:${M.logLine},logSection:${M.logSection},` +
      `logWorkerEntries:${M.logWorkerEntries},logText:${M.logText},logBuf:${M.logBuf}};`)
    ("https://api.example");
  // Chưa làm gì: nhật ký trống, xuất ra một dòng ngắn, không log ban đầu.
  assert.equal(api.logBuf.length, 0);
  assert.equal(api.logText(), "Chưa có thao tác nào.\n");
  assert.equal(api.logBuf.length, 0, "dòng trống không ghi vào log tích lũy");
  const tWorker = Date.UTC(2027, 0, 1, 11, 54, 17, 928); // 18:54:17.928 giờ VN
  api.logSection("Đăng nhập");
  api.logWorkerEntries([
    { t: tWorker, level: "OK", msg: "LoginPrepare (256) thành công: result=0 (SUCCESS) (120ms)" },
    { t: tWorker + 479, level: "OK", msg: "Login (257) thành công: result=0 (SUCCESS), uid=632284473 (93ms)" },
    "[11:54:18.505 UTC] session_token (278) thành công: result=0 (SUCCESS) (45ms)", // log cũ: bỏ timestamp UTC
  ]);
  const text = api.logText();
  // không header/tóm tắt/log ban đầu; log bắt đầu ngay bằng phân đoạn
  assert.ok(text.startsWith("=== Đăng nhập"), text);
  assert.ok(!text.includes("Thiết bị") && !text.includes("Trình duyệt:"));
  for (const gone of ["nhật ký chẩn đoán", "Xuất lúc:", "Trang:", "API_BASE:",
                      "User-Agent:", "Tóm tắt:", "=== Xuất nhật ký", "Mở trang"])
    assert.ok(!text.includes(gone), gone);
  // phân đoạn + định dạng dòng thống nhất, một timestamp duy nhất
  assert.ok(/=== Đăng nhập — \d{2}:\d{2}:\d{2} ===/.test(text));
  assert.ok(!text.includes("[worker]") && !text.includes("UTC]"));
  const entryLines = text.split("\n").filter((l) => l.startsWith("["));
  assert.equal(entryLines.length, 3, entryLines.join("\n"));
  for (const l of entryLines)
    assert.ok(/^\[\d{2}:\d{2}:\d{2}\.\d{3}\] \[(INFO|OK|LỖI|CẢNH BÁO)\] /.test(l), l);
  // timestamp Worker đổi sang giờ địa phương của máy chạy test
  const d = new Date(tWorker);
  const pad = (n) => String(n).padStart(2, "0");
  const expect = `[${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.928] [OK] LoginPrepare (256) thành công: result=0 (SUCCESS) (120ms)`;
  assert.ok(text.includes(expect), expect + "\n" + text);
  assert.ok(text.indexOf("LoginPrepare (256) thành công")
            < text.indexOf("Login (257) thành công"));
  assert.ok(text.indexOf("Login (257) thành công") < text.indexOf("session_token (278) thành công"));

  // Sắp xếp timestamp tăng dần trong mỗi đoạn: dòng phía trình duyệt
  // timestamp muộn (t+900) có thể được ghi TRƯỚC các dòng Worker sớm hơn
  // (log Worker chỉ chèn vào sau khi nhận phản hồi, đồng hồ hai phía có
  // thể lệch); khi xuất phải xếp lại tăng dần, stable với timestamp
  // bằng nhau, đoạn + dòng thiết bị giữ nguyên chỗ.
  const t0 = Date.UTC(2027, 0, 1, 12, 2, 37, 562);
  api.logBuf.push({ t: t0, section: "Upload avatar" });
  api.logBuf.push({ t: t0, level: "INFO",
    msg: "Ảnh xuất từ canvas: chính 960×960 q95, 225810 byte; thumbnail 480×480 q92, 66870 byte; zoom=1.000, offset crop=(0, 0)" });
  api.logBuf.push({ t: t0 + 900, level: "OK",
                    msg: "Upload thành công: 8 chunk (100ms)" });
  api.logWorkerEntries([
    { t: t0 + 394, level: "OK", msg: "LoginPrepare (256) thành công: result=0 (SUCCESS) (120ms)" },
    { t: t0 + 394, level: "OK", msg: "Login (257) thành công: result=0 (SUCCESS), uid=632284473 (93ms)" },
    { t: t0 + 625, level: "OK", msg: "session_token (278) thành công: result=0 (SUCCESS) (45ms)" },
    { t: t0 + 900, level: "OK", msg: "UserInfoUpdate (295) thành công: result=0 (SUCCESS), avatar_id gửi 32 byte, reply 64 ký tự hex (80ms)" },
  ]);
  const sorted = api.logText();
  assert.ok(sorted.startsWith("=== Đăng nhập"), sorted);
  const secStart = sorted.lastIndexOf("=== Upload avatar");
  assert.ok(secStart > 0);
  const secLines = sorted.slice(secStart).split("\n")
    .filter((l) => l.startsWith("["));
  const stamps = secLines.map((l) => l.slice(1, 13));
  assert.deepEqual(stamps, [...stamps].sort(),
                   "timestamp trong đoạn phải tăng dần: " + secLines.join("\n"));
  const pos = (s) => secLines.findIndex((l) => l.includes(s));
  assert.ok(pos("Ảnh xuất") < pos("LoginPrepare (256) thành công"));
  assert.ok(pos("LoginPrepare (256) thành công") < pos("Login (257) thành công"),
            "timestamp bằng nhau giữ nguyên thứ tự gốc");
  assert.ok(pos("session_token (278) thành công") < pos("Upload thành công"));
  assert.ok(pos("Upload thành công") < pos("UserInfoUpdate (295) thành công"),
            "timestamp bằng nhau giữ nguyên thứ tự gốc");
  console.log("Định dạng nhật ký (trống ban đầu/mức độ/phân đoạn/chi tiết): OK");
  console.log("Sắp xếp timestamp tăng dần trong đoạn (stable): OK");
}


// Chống lạm dụng web công khai: rate limit IP (KV), khóa theo tài khoản,
// Turnstile tùy chọn, security headers. Không kết nối Garena/Cloudflare.
{
  const mockKv = () => {
    const store = new Map();
    return { store,
      get: async (k) => store.has(k) ? store.get(k) : null,
      put: async (k, v) => { store.set(k, v); },
      delete: async (k) => { store.delete(k); } };
  };
  const t0 = Date.UTC(2027, 0, 1, 12, 0, 0);

  // Thiếu KV binding: bỏ qua, không lỗi
  assert.equal((await checkIpRateLimit({}, "1.2.3.4", "/api/login", t0)).allowed, true);
  assert.equal((await checkAccountLock({}, "user", t0)).allowed, true);
  assert.equal((await recordLoginFailure({}, "user", t0)).skipped, true);
  await clearLoginFailures({}, "user");

  // Rate limit IP: login 10/10 phút, upload 20/giờ, IP khác không ảnh hưởng
  const kv = mockKv(); const env = { RATE_LIMIT: kv };
  assert.equal(RATE_LIMITS["/api/login"].limit, 10);
  assert.equal(RATE_LIMITS["/api/upload"].limit, 20);
  for (let i = 0; i < 10; i++)
    assert.equal((await checkIpRateLimit(env, "1.2.3.4", "/api/login", t0)).allowed, true);
  const blocked = await checkIpRateLimit(env, "1.2.3.4", "/api/login", t0);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfter > 0 && blocked.retryAfter <= 600);
  assert.equal((await checkIpRateLimit(env, "5.6.7.8", "/api/login", t0)).allowed, true);
  assert.equal((await checkIpRateLimit(env, "1.2.3.4", "/api/upload", t0)).allowed, true);
  // Qua cửa sổ mới thì được lại
  assert.equal((await checkIpRateLimit(env, "1.2.3.4", "/api/login", t0 + 601_000)).allowed, true);
  // Qua fetch handler: IP đã vượt ngưỡng -> HTTP 429 + Retry-After + log CẢNH BÁO,
  // không chạm Garena (không import cloudflare:sockets ở bước guard).
  res = await worker.fetch(new Request("https://x.workers.dev/api/login", {
    method: "POST", headers: { "Content-Type": "application/json",
                                "CF-Connecting-IP": "1.2.3.4" },
    body: JSON.stringify({ account: "u", password: "p" }) }), env);
  // (cửa sổ hiện tại theo giờ thật khác t0 nên có thể chưa bị chặn; ép chặn
  // bằng cách điền sẵn bộ đếm của cửa sổ hiện tại rồi gọi lại)
  if (res.status !== 429) {
    const nowSec = Math.floor(Date.now() / 1000);
    const ws = Math.floor(nowSec / 600) * 600;
    kv.store.set(`rl:ip:login:1.2.3.4:${ws}`, "10");
    res = await worker.fetch(new Request("https://x.workers.dev/api/login", {
      method: "POST", headers: { "Content-Type": "application/json",
                                  "CF-Connecting-IP": "1.2.3.4" },
      body: JSON.stringify({ account: "u", password: "p" }) }), env);
  }
  assert.equal(res.status, 429);
  assert.ok(Number(res.headers.get("Retry-After")) > 0);
  const blockedBody = await res.json();
  assert.equal(blockedBody.ok, false);
  assert.ok(blockedBody.error.includes("thử lại sau"), blockedBody.error);
  assert.ok(blockedBody.retry_after > 0);
  assert.equal(blockedBody.log[0].level, "CẢNH BÁO");

  // Khóa theo tài khoản: 5 lần thất bại/15 phút -> khóa 15 phút, thông
  // báo chung chung; KV chỉ chứa hash SHA-256, không tên tài khoản thô.
  const kv2 = mockKv(); const env2 = { RATE_LIMIT: kv2 };
  assert.equal(isAuthFailure({ result: 3 }), true);
  assert.equal(isAuthFailure({ result: 105 }), false);
  assert.equal(isAuthFailure({ result: 159 }), false);
  for (let i = 1; i <= 4; i++) {
    const rec = await recordLoginFailure(env2, "Grace.User", t0);
    assert.equal(rec.count, i); assert.equal(rec.locked, false);
  }
  assert.equal((await checkAccountLock(env2, "grace.user", t0)).allowed, true);
  const rec5 = await recordLoginFailure(env2, "GRACE.USER", t0);
  assert.equal(rec5.locked, true); assert.equal(rec5.retryAfter, 900);
  const lock = await checkAccountLock(env2, "grace.user", t0 + 60_000);
  assert.equal(lock.allowed, false); assert.equal(lock.retryAfter, 840);
  for (const k of kv2.store.keys()) {
    assert.ok(!k.toLowerCase().includes("grace"), k);
    assert.ok(/^fail:acct:[0-9a-f]{64}$/.test(k), k);
  }
  assert.equal(await accountHash(" Grace.User "), await accountHash("grace.user"));
  // Hết 15 phút khóa thì mở lại; thành công xóa bộ đếm
  assert.equal((await checkAccountLock(env2, "grace.user", t0 + 901_000)).allowed, true);
  await recordLoginFailure(env2, "other", t0);
  await clearLoginFailures(env2, "other");
  assert.equal((await recordLoginFailure(env2, "other", t0)).count, 1);
  // Qua fetch handler: tài khoản đang khóa -> 429 thông báo chung chung
  const kv3 = mockKv();
  const hash = await accountHash("lockeduser");
  kv3.store.set(`fail:acct:${hash}`, JSON.stringify(
    { count: 5, firstAt: Date.now(), lockedUntil: Date.now() + 600_000 }));
  res = await worker.fetch(new Request("https://x.workers.dev/api/login", {
    method: "POST", headers: { "Content-Type": "application/json",
                                "CF-Connecting-IP": "9.9.9.9" },
    body: JSON.stringify({ account: "lockeduser", password: "p" }) }),
    { RATE_LIMIT: kv3 });
  assert.equal(res.status, 429);
  const lockBody = await res.json();
  assert.ok(lockBody.error.includes("tạm thời bị giới hạn"), lockBody.error);
  assert.ok(!lockBody.error.includes("lockeduser"));
  assert.equal(lockBody.log[0].level, "CẢNH BÁO");

  // Turnstile: tắt khi không có secret; bật thì thiếu/sai token bị chặn,
  // token đúng qua siteverify (mock fetch) thì qua.
  assert.deepEqual(await verifyTurnstile({}, "", "1.2.3.4"),
                   { ok: true, skipped: true });
  const tsEnv = { TURNSTILE_SECRET: "secret" };
  assert.equal((await verifyTurnstile(tsEnv, "", "1.2.3.4")).ok, false);
  const mockSiteverify = (success) => async (url, init) => {
    assert.equal(url, "https://challenges.cloudflare.com/turnstile/v0/siteverify");
    assert.equal(init.body.get("secret"), "secret");
    assert.equal(init.body.get("response"), "tok");
    assert.equal(init.body.get("remoteip"), "1.2.3.4");
    return { json: async () => ({ success }) };
  };
  assert.equal((await verifyTurnstile(tsEnv, "tok", "1.2.3.4", mockSiteverify(true))).ok, true);
  assert.equal((await verifyTurnstile(tsEnv, "tok", "1.2.3.4", mockSiteverify(false))).ok, false);
  assert.equal((await verifyTurnstile(tsEnv, "tok", "1.2.3.4",
    async () => { throw new Error("down"); })).ok, false);
  // Qua fetch handler: bật secret mà thiếu token -> 403, log CẢNH BÁO
  res = await worker.fetch(new Request("https://x.workers.dev/api/login", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ account: "u", password: "p" }) }),
    { TURNSTILE_SECRET: "secret" });
  assert.equal(res.status, 403);
  const tsBody = await res.json();
  assert.ok(tsBody.error.includes("chống bot"), tsBody.error);
  assert.equal(tsBody.log[0].level, "CẢNH BÁO");

  // Security headers trên HTML, API JSON, OPTIONS, 404
  for (const [label, r] of [
    ["html", await worker.fetch(new Request("https://x.workers.dev/"), {})],
    ["status", await worker.fetch(new Request("https://x.workers.dev/api/status"), {})],
    ["options", await worker.fetch(new Request("https://x.workers.dev/api/login",
      { method: "OPTIONS", headers: { Origin: "https://foo.pages.dev" } }), {})],
    ["404", await worker.fetch(new Request("https://x.workers.dev/nope"), {})],
    ["preview400", await worker.fetch(new Request(
      "https://x.workers.dev/api/preview?file=bad"), {})],
  ]) {
    assert.equal(r.headers.get("X-Content-Type-Options"), "nosniff", label);
    assert.equal(r.headers.get("Referrer-Policy"), "no-referrer", label);
    assert.equal(r.headers.get("X-Frame-Options"), "DENY", label);
    const csp = r.headers.get("Content-Security-Policy") || "";
    assert.ok(csp.includes("default-src 'none'"), label + " " + csp);
    assert.ok(csp.includes("frame-ancestors 'none'"), label);
    assert.ok(csp.includes("script-src 'unsafe-inline' https://challenges.cloudflare.com"), label);
    assert.ok(csp.includes("img-src 'self' data: blob: http://captcha.garena.com"), label);
    assert.ok(csp.includes("frame-src https://challenges.cloudflare.com"), label);
  }
  assert.ok(SECURITY_HEADERS["Content-Security-Policy"].includes("connect-src 'self'"));
  console.log("Chống lạm dụng (rate limit IP/khóa tài khoản/Turnstile/security headers): OK");
}

// Chống vỡ + làm nét tự động (luôn bật, không công tắc) + bỏ dòng
// preview + bỏ ô Loại tài khoản.
{
  const srcPage = readFileSync(new URL("./index.src.html", import.meta.url), "utf8");
  // Dòng dưới preview đã bỏ hẳn
  for (const gone of ["file thật server đang giữ",
                      "thử tăng quality/thumbnail rồi upload lại"])
    assert.ok(!page.includes(gone) && !srcPage.includes(gone), gone);
  // Không ô Loại tài khoản; payload cố định account_type auto
  assert.ok(!page.includes('id="accountType"') && !page.includes("Loại tài khoản"));
  assert.ok(page.includes('account_type:"auto"'));
  assert.ok(page.includes(".loginRow{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}"));
  // Tự động hoàn toàn: không công tắc/checkbox làm nét, có ghi chú luôn bật
  assert.ok(!page.includes('id="sharpen') && !/type="checkbox"[^>]*nét/.test(page));
  assert.ok(page.includes("Chống vỡ + làm nét tự động luôn bật."));
  // Log ghi mức xử lý đã dùng
  assert.ok(page.includes("Xử lý ảnh tự động: chống vỡ + làm nét, scale chính="));
  assert.ok(page.includes("unsharp chính=") && page.includes("unsharp thumbnail="));
  // Pipeline trong bản nguồn: step-down + smoothing high + unsharp
  for (const kept of ["function renderCrop(size)", "function unsharpMask(",
                      "function sharpenAmountFor(", "imageSmoothingQuality = \"high\"",
                      "while (curCanvas.width / 2 >= size)",
                      "getImageData(0, 0, size, size)", "putImageData(imageData, 0, 0)"])
    assert.ok(srcPage.includes(kept), kept);
  // Chạy thật hàm làm nét trích từ bản nguồn trên dữ liệu mẫu
  const start = srcPage.indexOf("function sharpenAmountFor(");
  const end = srcPage.indexOf("function exportJPEG(");
  assert.ok(start > 0 && end > start);
  const fns = new Function(srcPage.slice(start, end) +
    "; return { sharpenAmountFor, unsharpMask };")();
  // Cường độ thích ứng: phóng to > thu nhỏ; thumbnail nhẹ hơn ảnh chính
  assert.ok(fns.sharpenAmountFor(2, false) > fns.sharpenAmountFor(0.5, false));
  assert.ok(fns.sharpenAmountFor(1, true) < fns.sharpenAmountFor(1, false));
  const W = 16, H = 16;
  const mk = (fn) => {
    const data = new Uint8ClampedArray(W * H * 4);
    for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
      const i = (y * W + x) * 4, v = fn(x, y);
      data[i] = data[i + 1] = data[i + 2] = v; data[i + 3] = 255;
    }
    return { data, width: W, height: H };
  };
  // Cạnh dọc 80|180: pixel sát cạnh phải tương phản hơn sau làm nét,
  // vùng phẳng xa cạnh gần như không đổi (threshold).
  const edge = mk((x) => x < 8 ? 80 : 180);
  const applied = fns.unsharpMask(edge, fns.sharpenAmountFor(2, false), 2);
  assert.ok(applied > 0);
  const px = (img, x, y) => img.data[(y * W + x) * 4];
  assert.ok(px(edge, 7, 8) < 80, "phía tối của cạnh phải tối hơn: " + px(edge, 7, 8));
  assert.ok(px(edge, 8, 8) > 180, "phía sáng của cạnh phải sáng hơn: " + px(edge, 8, 8));
  assert.ok(Math.abs(px(edge, 1, 8) - 80) <= 1, "vùng phẳng không đổi");
  assert.ok(Math.abs(px(edge, 14, 8) - 180) <= 1, "vùng phẳng không đổi");
  // Ảnh phẳng hoàn toàn: không đổi pixel nào
  const flat = mk(() => 128);
  fns.unsharpMask(flat, 1, 2);
  assert.ok(flat.data.every((v, i) => v === (i % 4 === 3 ? 255 : 128)));
  console.log("Chống vỡ/làm nét tự động + bỏ preview line + bỏ Loại tài khoản: OK");
}

// Không còn chức năng thông tin tài khoản: frontend chỉ hiện pill
// "Đăng nhập thành công", backend không gửi 295-chỉ-uid lấy info và
// /api/login + /api/upload không trả trường info.
{
  const src = readFileSync(new URL("./index.src.html", import.meta.url), "utf8");
  const workerSrc = readFileSync(new URL("./worker.js", import.meta.url), "utf8");
  for (const gone of ["accountInfoHtml", "accInfo", "accAvatar", "[\"Nickname\"",
                      "[\"Username\"", "Phiên bản hồ sơ", "res.info"])
    assert.ok(!src.includes(gone) && !page.includes(gone), gone);
  for (const gone of ["getAccountInfo", "parseAccountInfo", "avatarDisplayUrl",
                      "accountInfo", "Đã tải thông tin tài khoản",
                      "Không tải được thông tin tài khoản"])
    assert.ok(!workerSrc.includes(gone), gone);
  assert.ok(!/return \{ ok: true, uid, info/.test(workerSrc));
  assert.ok(workerSrc.includes("games ? { ok: true, uid, games } : { ok: true, uid }"));
  console.log("Đã gỡ thông tin tài khoản (frontend + backend): OK");
}


// Hồ sơ game: parse phòng thủ gameStats, log CHỈ tên khóa, fetch trước
// + fallback raw TCP, lỗi API trả null + 1 dòng cảnh báo (không hỏng
// đăng nhập). Không token/thông tin cá nhân trong kết quả.
{
  const payload = {
    userProfile: { username: "secretuser", nickname: "0901234567", avatarUrl: "x" },
    gameProfiles: [
      { gameId: 1, gameName: "Liên Quân Mobile",
        gameStats: { name: "NhânVậtA", level: 30, rank: "Cao Thủ",
          num_match: 1234, win_rate: 52.34, mvp_cnt: 100, kill_cnt: 5000,
          assist_cnt: 6000, skill_level: 5, hero_cnt: 99, skin_cnt: 88,
          redirect_url: "http://example.invalid" },
        forumStats: { level: 9, posts: 10 } },
      { gameId: 2, gameName: "Game B", gameStats: "{\"name\":\"B\",\"level\":\"12\"}" },
      { gameId: 3, gameName: "", gameStats: null },
      "rác", null,
    ],
  };
  const logger = new Logger();
  const games = parseGameProfile(payload, logger);
  assert.equal(games.length, 2);
  assert.deepEqual(games[0], { gameName: "Liên Quân Mobile", name: "NhânVậtA",
    level: 30, rank: "Cao Thủ", num_match: 1234, win_rate: 52.34,
    mvp_cnt: 100, kill_cnt: 5000, assist_cnt: 6000, skill_level: 5 });
  assert.deepEqual(games[1], { gameName: "Game B", name: "B", level: "12" });
  const gamesJson = JSON.stringify(games);
  for (const gone of ["secretuser", "0901234567", "hero_cnt", "skin_cnt",
                      "redirect_url", "forumStats", "userProfile"])
    assert.ok(!gamesJson.includes(gone), gone);
  // log tên khóa (kể cả khóa ẩn hero/skin để kiểm chứng), không giá trị
  const keyLog = logger.lines.map((l) => l.msg).join("\n");
  assert.ok(keyLog.includes("khóa gameStats = name, level, rank, num_match, " +
    "win_rate, mvp_cnt, kill_cnt, assist_cnt, skill_level, hero_cnt, " +
    "skin_cnt, redirect_url"), keyLog);
  assert.ok(!keyLog.includes("NhânVậtA") && !keyLog.includes("0901234567"));

  // fetch thành công: đúng URL + header Session-Key/Accept, không fallback
  {
    let seen = null;
    const lg = new Logger();
    const out = await fetchGameProfile(
      () => { throw new Error("không được fallback"); }, 632284473n, "APPTOKEN", lg,
      { fetchFn: async (url, init) => { seen = { url, init };
          return { ok: true, status: 200, json: async () => payload }; } });
    assert.equal(out.length, 2);
    assert.equal(seen.url,
      "http://gameprofile.garenanow.com/api/game_profile/?uid=632284473&region=vn&native=1");
    assert.equal(seen.init.headers["Session-Key"], "APPTOKEN");
    assert.equal(seen.init.headers["Accept"], "application/json");
    assert.ok(lg.lines.some((l) => /^Hồ sơ game: HTTP 200, 2 game \(\d+ms\)$/.test(l.msg)
      && l.level === "OK"), JSON.stringify(lg.lines));
    assert.ok(!JSON.stringify(lg.lines).includes("APPTOKEN"));
  }
  // fetch lỗi -> fallback raw TCP đúng host/path/header
  {
    const body = JSON.stringify(payload);
    const state = {}; let target = null;
    const lg = new Logger();
    const out = await fetchGameProfile(
      (t) => { target = t; return fakeSocket(
        [`HTTP/1.1 200 OK\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`], state); },
      123n, "APPTOKEN", lg,
      { fetchFn: async () => { throw new Error("fetch http bị chặn"); } });
    assert.equal(out.length, 2);
    assert.deepEqual(target, { hostname: "gameprofile.garenanow.com", port: 80 });
    const req = Buffer.concat(state.writes.map((w) => Buffer.from(w))).toString("utf8");
    assert.ok(req.startsWith(
      "GET /api/game_profile/?uid=123&region=vn&native=1 HTTP/1.1\r\n" +
      "Host: gameprofile.garenanow.com\r\nSession-Key: APPTOKEN\r\n" +
      "Accept: application/json\r\n"), req.slice(0, 200));
  }
  // cả fetch lẫn TCP lỗi -> null + đúng 1 dòng cảnh báo, không ném lỗi
  {
    const lg = new Logger();
    const out = await fetchGameProfile(
      () => fakeSocket([], {}), 123n, "APPTOKEN", lg,
      { fetchFn: async () => ({ ok: false, status: 503, json: async () => ({}) }) });
    assert.equal(out, null);
    const warns = lg.lines.filter((l) => l.level === "CẢNH BÁO");
    assert.equal(warns.length, 1, JSON.stringify(lg.lines));
    assert.ok(warns[0].msg.startsWith("Hồ sơ game: không tải được ("), warns[0].msg);
    assert.ok(warns[0].msg.includes("bỏ qua"));
    assert.ok(!warns[0].msg.includes("APPTOKEN"));
  }
  // app token: getSessionToken(10037) gửi app_id tag 1, không ghi đè token upload
  {
    const lg = new Logger();
    const client = new GarenaClient("mconnect.gxx.garenanow.com", 19000, lg,
      () => { throw new Error("no socket"); });
    client.sessionToken = "UPLOADTOKEN";
    let sent = null;
    client.request = async (command, body) => {
      assert.equal(command, 278); sent = body;
      return pbBytes(1, "APPTOKEN");
    };
    assert.equal(await client.getSessionToken(10037), "APPTOKEN");
    assert.equal(pbParse(sent).get(1)[0], 10037n);
    assert.equal(client.sessionToken, "UPLOADTOKEN");
    assert.ok(lg.lines.some((l) => l.msg.includes("app_id=10037")));
  }
  // Frontend: card riêng "Hồ sơ game" ẩn mặc định, ngoài card bước 1
  assert.ok(page.includes('id="gameProfileCard" style="display:none"'));
  assert.ok(page.includes("<h2>Hồ sơ game</h2>"));
  assert.ok(page.indexOf('id="loginState"') < page.indexOf('id="gameProfileCard"'));
  assert.ok(page.indexOf('id="gameProfileCard"') < page.indexOf("Chọn &amp; căn ảnh vuông"));
  assert.ok(page.includes(`function ${M.renderGames}(`));
  assert.ok(page.includes(`${M.renderGames}(${M.res}.games)`));
  for (const label of ["Nhân vật", "Cấp độ", "Hạng", "Số trận",
                       "Tỉ lệ thắng", "MVP", "Hạ gục", "Hỗ trợ"])
    assert.ok(page.includes(label), label);
  console.log("Hồ sơ game (parse/log khóa/fetch+fallback/lỗi bỏ qua/card riêng): OK");
}

console.log("\nTất cả test offline đều đạt. (Chưa kết nối Garena.)");
