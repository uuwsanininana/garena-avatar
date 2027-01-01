// Garena Avatar Worker — upload avatar trực tiếp, chống vỡ ảnh.
// Một file duy nhất: phục vụ giao diện + API, nói chuyện TCP với Garena
// bằng cloudflare:sockets. Port từ bản Python local (app.py) đã kiểm chứng
// đăng nhập + upload thật ngày 01/01/2027.
//
// Biến môi trường / binding (Settings của Worker):
//   DEVICE_ID        (tùy chọn) 16 ký tự hex ổn định gửi kèm lúc đăng nhập.
//   RATE_LIMIT       (tùy chọn) KV namespace chống lạm dụng (rate limit
//                    theo IP + khóa tạm theo tài khoản). Không gắn thì bỏ qua.
//   TURNSTILE_SECRET (tùy chọn) secret Turnstile; đặt thì /api/login và
//                    /api/upload yêu cầu turnstile_token hợp lệ.
// Không có mã truy cập: URL công khai, ai biết URL cũng gọi được API,
// nên vận hành công khai nên gắn RATE_LIMIT và bật Turnstile.
// Không log mật khẩu/token/session_key; log trả về frontend đã redact.

const CLIENT_VERSION = 283;
const VERSION_NAME = "2.4.6.107";
const CLIENT_TYPE = 4352;              // CLIENT_ANDROID_GOOGLE_PLAY
const CLIENT_ANDROID_INTERNAL = 4354n; // đóng gói request id
const PLATFORM_ANDROID = 17;
const USER_STATUS_MOBILE_ACTIVE = 4608;
const CMD_LOGIN_PREPARE = 256, CMD_LOGIN = 257;
const CMD_SESSION_TOKEN_GET = 278, CMD_USER_INFO_UPDATE = 295;
const CHUNK_SIZE = 40960;
const DEFAULT_TCP_HOST = "mconnect.gxx.garenanow.com";
const DEFAULT_TCP_PORT = 19000;
const DEFAULT_MODEL = "Pixel 6";  // model gửi kèm upload, cố định ở backend
const UPLOAD_HOST = "f.gxx.garenanow.com";
// device_id mặc định cố định (không phải secret). Đổi qua env DEVICE_ID.
const DEFAULT_DEVICE_ID = "a1b2c3d4e5f60718";

const RESULT_NAMES = {
  0:"SUCCESS",1:"ERROR_UNKNOWN",2:"ERROR_PARAMS",3:"ERROR_AUTH",
  100:"ERROR_CUSTOM_START",101:"ERROR_ACCOUNT_NOT_EXIST",102:"ERROR_ACCOUNT_EXIST",
  103:"ERROR_ACCOUNT_LOCKED",104:"ERROR_VERSION_TOO_LOW",105:"ERROR_CAPTCHA",
  106:"ERROR_INSECURE_PASSWORD",107:"ERROR_TOKEN_EXPIRED",108:"ERROR_MEMBER_NOT_EXIST",
  109:"ERROR_MEMBER_EXIST",110:"ERROR_DECRYPT",111:"ERROR_ALREADY_LOGIN",
  112:"ERROR_MISSING_PREPARE_LOGIN",120:"ERROR_SESSION_BLOCKED",125:"ERROR_USER_OFFLINE",
  138:"ERROR_ACCOUNT_STATUS_INVALID",143:"ERROR_SESSION_OFFLINE",
  144:"ERROR_FEATURE_DEPRECATED",156:"ERROR_WRONG_AUTH_TYPE",
  157:"ERROR_EMAIL_NOT_VERIFIED",158:"ERROR_COUNTRY_LIMIT",159:"ERROR_IP_LIMIT",
  170:"ERROR_ACCOUNT_NO_PASSWORD",171:"ERROR_PACKET_SIZE_EXCEED_LIMIT",
  173:"ERROR_AUTH_USER_BAN",174:"ERROR_AUTH_SECURITY_BAN",
};

// Thông báo tiếng Việt thân thiện theo mã result của Garena (log vẫn ghi
// nguyên mã + tên lỗi để chẩn đoán).
export const RESULT_MESSAGES = {
  3: "Sai tài khoản hoặc mật khẩu. Kiểm tra lại thông tin đăng nhập rồi thử lại.",
  101: "Tài khoản không tồn tại. Kiểm tra lại tên đăng nhập/email/số điện thoại và loại tài khoản đã chọn.",
  103: "Tài khoản đang bị khóa. Hãy đăng nhập qua trang/app chính thức của Garena để xem lý do và mở khóa.",
  105: "Garena yêu cầu nhập mã captcha. Hãy nhập mã trong ảnh rồi thử lại.",
  158: "Garena giới hạn đăng nhập theo quốc gia (ERROR_COUNTRY_LIMIT). Thử lại sau hoặc đăng nhập qua app chính thức.",
  159: "Garena giới hạn đăng nhập theo địa chỉ IP (ERROR_IP_LIMIT). Thử lại sau ít phút.",
  173: "Tài khoản bị cấm đăng nhập (ERROR_AUTH_USER_BAN). Liên hệ hỗ trợ Garena để biết thêm chi tiết.",
  174: "Tài khoản bị cấm đăng nhập vì lý do bảo mật (ERROR_AUTH_SECURITY_BAN). Liên hệ hỗ trợ Garena để biết thêm chi tiết.",
};
export function friendlyResultMessage(result, command) {
  const name = RESULT_NAMES[result] || "ERROR_?";
  const friendly = RESULT_MESSAGES[result];
  return friendly
    ? `${friendly} (result=${result} ${name})`
    : `Server trả lỗi lệnh ${command}: result=${result} (${name})`;
}

const enc = new TextEncoder(), dec = new TextDecoder();
const concat = (parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const toHex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));

// ---------------------------------------------------------------- XTEA-CBC biến thể
const MASK = 0xffffffff, DELTA = 0x9e3779b9, MASK64 = 0xffffffffffffffffn;
const f32 = (v) => ((((v << 4) ^ (v >>> 5)) + v) >>> 0);
function keyWords(key) {
  const dv = new DataView(key.buffer, key.byteOffset, Math.min(16, key.length));
  const k = [0, 0, 0, 0];
  for (let i = 0; i < 4 && i * 4 + 4 <= key.length; i++) k[i] = dv.getUint32(i * 4, true);
  return k;
}
export function xteaEncryptBlock(block, key) {
  const k = keyWords(key);
  let v0 = Number(block & 0xffffffffn), v1 = Number((block >> 32n) & 0xffffffffn), s = 0;
  for (let i = 0; i < 32; i++) {
    v0 = (v0 + (f32(v1) ^ ((s + k[s & 3]) >>> 0))) >>> 0;
    s = (s + DELTA) >>> 0;
    v1 = (v1 + (f32(v0) ^ ((s + k[(s >>> 11) & 3]) >>> 0))) >>> 0;
  }
  return (BigInt(v1) << 32n) | BigInt(v0);
}
export function xteaDecryptBlock(block, key) {
  const k = keyWords(key);
  let v0 = Number(block & 0xffffffffn), v1 = Number((block >> 32n) & 0xffffffffn);
  let s = (DELTA * 32) >>> 0;
  for (let i = 0; i < 32; i++) {
    v1 = (v1 - (f32(v0) ^ ((s + k[(s >>> 11) & 3]) >>> 0))) >>> 0;
    s = (s - DELTA) >>> 0;
    v0 = (v0 - (f32(v1) ^ ((s + k[s & 3]) >>> 0))) >>> 0;
  }
  return (BigInt(v1) << 32n) | BigInt(v0);
}
const blocksOf = (data) => {
  const dv = new DataView(data.buffer, data.byteOffset, data.length), out = [];
  for (let i = 0; i < data.length; i += 8) out.push(dv.getBigUint64(i, true));
  return out;
};
const bytesOfBlocks = (blocks) => {
  const out = new Uint8Array(blocks.length * 8), dv = new DataView(out.buffer);
  blocks.forEach((b, i) => dv.setBigUint64(i * 8, b, true));
  return out;
};
export function cbcEncrypt(data, key, r) {
  if (r === undefined) {
    const b = new Uint8Array(8); crypto.getRandomValues(b);
    r = new DataView(b.buffer).getBigUint64(0, true);
  }
  const pad = 8 - (data.length % 8);
  const padded = concat([data, new Uint8Array(pad).fill(pad)]);
  let prev = xteaEncryptBlock(r, key), total = r;
  const out = [prev];
  for (const p of blocksOf(padded)) {
    total = (total + p) & MASK64;
    prev = xteaEncryptBlock(p ^ prev, key);
    out.push(prev);
  }
  out.push(xteaEncryptBlock(prev ^ total, key));
  return bytesOfBlocks(out);
}
export function cbcDecrypt(data, key) {
  if (data.length % 8 || data.length < 24) return null;
  const c = blocksOf(data);
  const checksum = c[c.length - 2] ^ xteaDecryptBlock(c[c.length - 1], key);
  const plain = [];
  for (let i = 1; i < c.length - 1; i++) plain.push(xteaDecryptBlock(c[i], key) ^ c[i - 1]);
  const r = xteaDecryptBlock(c[0], key);
  const sum = plain.reduce((a, p) => (a + p) & MASK64, r);
  if (sum !== checksum) return null;
  const raw = bytesOfBlocks(plain), pad = raw[raw.length - 1];
  if (pad < 1 || pad > 8) return null;
  for (let i = 1; i <= pad; i++) if (raw[raw.length - i] !== pad) return null;
  return raw.slice(0, raw.length - pad);
}

// ---------------------------------------------------------------- MD5 (WebCrypto không có MD5)
export function md5Hex(input) {
  const bytes = typeof input === "string" ? enc.encode(input) : input;
  const S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
             5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
             4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
             6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
  const K = Array.from({length: 64}, (_, i) =>
    Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0);
  const len = bytes.length, total = (((len + 9 + 63) >> 6) << 6);
  const msg = new Uint8Array(total); msg.set(bytes); msg[len] = 0x80;
  const dv = new DataView(msg.buffer);
  dv.setUint32(total - 8, (len << 3) >>> 0, true);
  dv.setUint32(total - 4, Math.floor(len / 536870912), true);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const rot = (x, c) => ((x << c) | (x >>> (32 - c))) >>> 0;
  for (let off = 0; off < total; off += 64) {
    const M = Array.from({length: 16}, (_, i) => dv.getUint32(off + i * 4, true));
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16)      { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D;          g = (3 * i + 5) % 16; }
      else             { F = C ^ (B | ~D);       g = (7 * i) % 16; }
      F = (F + A + K[i] + M[g]) >>> 0;
      A = D; D = C; C = B;
      B = (B + rot(F, S[i])) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  const out = new Uint8Array(16), odv = new DataView(out.buffer);
  [a0, b0, c0, d0].forEach((v, i) => odv.setUint32(i * 4, v, true));
  return toHex(out);
}
async function sha256Hex(s) {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));
}
async function sha256Bytes(s) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)));
}

// ---------------------------------------------------------------- protobuf tối giản
function varint(n) {
  n = BigInt(n) & MASK64;
  const out = [];
  do {
    let b = Number(n & 0x7fn); n >>= 7n;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return new Uint8Array(out);
}
export const pbUint = (tag, v) => concat([varint(BigInt(tag << 3)), varint(v)]);
export const pbBytes = (tag, data) => {
  const b = typeof data === "string" ? enc.encode(data) : data;
  return concat([varint(BigInt((tag << 3) | 2)), varint(b.length), b]);
};
function readVarint(data, i) {
  let result = 0n, shift = 0n;
  for (;;) {
    const b = data[i++];
    result |= BigInt(b & 0x7f) << shift;
    if (!(b & 0x80)) return [result, i];
    shift += 7n;
  }
}
export function pbParse(data) {
  const fields = new Map(); let i = 0;
  while (i < data.length) {
    let key; [key, i] = readVarint(data, i);
    const tag = Number(key >> 3n), wire = Number(key & 7n);
    let val;
    if (wire === 0) [val, i] = readVarint(data, i);
    else if (wire === 2) { let ln; [ln, i] = readVarint(data, i); val = data.slice(i, i + Number(ln)); i += Number(ln); }
    else if (wire === 5) { val = data.slice(i, i + 4); i += 4; }
    else if (wire === 1) { val = data.slice(i, i + 8); i += 8; }
    else throw new Error("wire type không hỗ trợ: " + wire);
    if (!fields.has(tag)) fields.set(tag, []);
    fields.get(tag).push(val);
  }
  return fields;
}
const pbGet = (fields, tag, dflt = null) =>
  fields.has(tag) ? fields.get(tag)[0] : dflt;

// ---------------------------------------------------------------- framing
export function buildPacket(command, body, reqId, timestamp) {
  const header = concat([
    pbUint(1, (PLATFORM_ANDROID << 24) | CLIENT_VERSION),
    pbUint(2, reqId),
    pbUint(3, 2),                       // CMD_C2S_REQUEST
    pbUint(4, command),
    pbUint(6, timestamp || Math.floor(Date.now() / 1000)),
  ]);
  const out = new Uint8Array(2 + header.length + body.length);
  new DataView(out.buffer).setUint16(0, header.length, false);
  out.set(header, 2); out.set(body, 2 + header.length);
  return out;
}
export function parsePacket(payload) {
  if (payload.length < 2) throw new Error("packet quá ngắn");
  const hlen = new DataView(payload.buffer, payload.byteOffset).getUint16(0, false);
  return [pbParse(payload.slice(2, 2 + hlen)), payload.slice(2 + hlen)];
}

// ---------------------------------------------------------------- lỗi / log
class GarenaError extends Error {
  constructor(message, result = null, opts = {}) {
    super(message); this.result = result;
    this.retryable = !!opts.retryable;   // lỗi mạng/HTTP tạm thời, đáng thử lại
    this.business = !!opts.business;     // lỗi nghiệp vụ rõ ràng, không thử lại
    // Thông tin cho dòng log lỗi ngắn gọn (message đầy đủ vẫn trả cho UI):
    this.step = opts.step || null;             // LoginPrepare/Login/session_token/Upload/preview...
    this.logMsg = opts.logMsg || null;         // lý do ngắn thay cho message dài
    this.httpStatus = opts.httpStatus ?? null;
    this.durationMs = opts.durationMs ?? null;
    this.attempts = opts.attempts ?? null;     // số lần thử HTTP (khi > 1)
    this.errorCode = opts.errorCode ?? null;   // ErrorCode upload (11 = No Such Task)
  }
}
// Một dòng log lỗi duy nhất cho mỗi thao tác thất bại, thuật ngữ chuẩn:
// "Login thất bại: result=3 (ERROR_AUTH) (93ms)"
// "Upload chunk 3/8 thất bại: HTTP 502, sau 3 lần thử (1234ms)"
export function errorLogLine(e) {
  const detail = e.result != null
    ? `result=${e.result} (${RESULT_NAMES[e.result] || "ERROR_?"})`
    : (e.logMsg || e.message || String(e));
  const parts = [detail];
  if (e.httpStatus != null && !detail.includes(`HTTP ${e.httpStatus}`))
    parts.push(`HTTP ${e.httpStatus}`);
  if (e.attempts > 1) parts.push(`sau ${e.attempts} lần thử`);
  const suffix = e.durationMs != null ? ` (${e.durationMs}ms)` : "";
  return e.step ? `${e.step} thất bại: ${parts.join(", ")}${suffix}`
                : `${parts.join(", ")}${suffix}`;
}
// Nhật ký Worker: mỗi dòng là { t, level, msg } — t là epoch ms (UTC),
// level thuộc INFO/OK/LỖI/CẢNH BÁO. Frontend đổi t sang giờ địa phương
// và in đúng một timestamp [HH:MM:SS.mmm] [mức] nội dung, không trùng lặp.
// Log hành động chi tiết theo từng bước để dễ kiểm soát/theo dõi: mỗi
// bước một dòng kết quả kèm mã lệnh/result, HTTP status, dung lượng và
// thời lượng (LoginPrepare/Login/session_token/upload/chunk/
// UserInfoUpdate/preview). Không trùng lặp dòng gửi/nhận, không ghi
// req_id, số byte body/wire, origin, URL dài hay stack trace; vẫn redact
// mật khẩu/token/session_key.
export class Logger {
  constructor() { this.lines = []; this.secrets = []; }
  addSecret(v) { if (v) this.secrets.push(typeof v === "string" ? v : toHex(v)); }
  log(msg, level = "INFO") {
    let text = String(msg);
    for (const s of this.secrets) if (s && s.length >= 4) text = text.split(s).join("***");
    this.lines.push({ t: Date.now(), level, msg: text });
  }
  // Ghi kết quả một bước kèm thời lượng: timed("Login thành công", t0, "", "OK")
  // -> "Login thành công (93ms)".
  timed(label, t0, extra = "", level = "INFO") {
    this.log(`${label} (${extra ? extra + ", " : ""}${Date.now() - t0}ms)`, level);
  }
}

// avatar_id của UserInfoUpdate (295) là decodeHex(server FileName):
// FileName 64 ký tự hex -> 32 byte (xác nhận từ bytecode APK,
// profile/user/b/a -> base/network/b/k -> ByteString.decodeHex).
// Gửi MD5 thô 16 byte thì server vẫn SUCCESS nhưng game hiện placeholder.
export function avatarIdFromServerFilename(serverFilename) {
  if (typeof serverFilename !== "string" ||
      !/^[0-9a-f]{64}$/i.test(serverFilename))
    throw new GarenaError(
      `FileName server không hợp lệ (cần 64 ký tự hex): ${JSON.stringify(serverFilename ?? "")}`,
      null, { step: "UserInfoUpdate (295)",
              logMsg: `FileName server không hợp lệ: ${serverFilename || "(rỗng)"}` });
  return fromHex(serverFilename.toLowerCase());
}

// ---------------------------------------------------------------- client TCP
export class GarenaClient {
  constructor(host, port, logger, connectFn) {
    this.host = host; this.port = port; this.logger = logger;
    this.connectFn = connectFn;
    this.sessionKey = null; this.uid = null; this.sessionToken = null;
    this.counter = new DataView(crypto.getRandomValues(new Uint8Array(4)).buffer).getInt32(0, true);
    this.pending = new Map(); this.fragments = new Map(); this.alive = false;
  }
  async connect() {
    // Socket Workers kết nối lười (lazy): handshake thật xảy ra ở lần
    // ghi/đọc đầu tiên nên không ghi log kết nối; lỗi kết nối sẽ hiện ở
    // dòng lỗi của bước đầu tiên (LoginPrepare).
    this.socket = this.connectFn(
      { hostname: this.host, port: this.port },
      { secureTransport: "off", allowHalfOpen: false });
    this.writer = this.socket.writable.getWriter();
    this.alive = true;
    this.pump = this._reader();
  }
  async close() {
    this.alive = false; this.sessionKey = null; this.sessionToken = null;
    try { await this.writer?.close(); } catch {}
    try { await this.socket?.close(); } catch {}
  }
  _nextId() {
    const c = this.counter;
    this.counter = this.counter + 1 >= 2 ** 31 ? 0 : this.counter + 1;
    return (CLIENT_ANDROID_INTERNAL << 32n) | BigInt(c >>> 0);
  }
  async _reader() {
    const reader = this.socket.readable.getReader();
    let buf = new Uint8Array(0);
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buf = concat([buf, value]);
        while (buf.length >= 4) {
          const len = new DataView(buf.buffer, buf.byteOffset).getUint32(0, true);
          if (buf.length < 4 + len) break;
          const payload = buf.slice(4, 4 + len);
          buf = buf.slice(4 + len);
          this._dispatch(payload);
        }
      }
    } catch {
      // Không ghi log ở đây: bước đang chờ phản hồi (hoặc bước chốt
      // avatar đăng nhập lại) sẽ ghi đúng 1 dòng cho sự kiện này.
    } finally {
      this.alive = false;
      for (const entry of this.pending.values()) entry.resolve(null);
    }
  }
  _dispatch(payload) {
    if (this.sessionKey) {
      const plain = cbcDecrypt(payload, this.sessionKey);
      if (!plain) { this.logger.log("Bỏ qua packet không giải mã được", "CẢNH BÁO"); return; }
      payload = plain;
    }
    let header, body;
    try { [header, body] = parsePacket(payload); }
    catch { this.logger.log("Bỏ qua packet không hợp lệ", "CẢNH BÁO"); return; }
    const reqId = pbGet(header, 2, 0n), command = Number(pbGet(header, 4, 0n));
    const fragNum = Number(pbGet(header, 7, 0n) || 0), fragIdx = Number(pbGet(header, 8, 0n) || 0);
    if (fragNum > 1) {
      const parts = this.fragments.get(reqId) || {};
      parts[fragIdx] = body; this.fragments.set(reqId, parts);
      if (Object.keys(parts).length < fragNum) return;
      body = concat(Object.keys(parts).sort((a, b) => a - b).map((i) => parts[i]));
      this.fragments.delete(reqId);
    }
    const entry = this.pending.get(reqId);
    if (entry) entry.resolve([header, body]);
    else {
      // Notify không thuộc yêu cầu nào: chỉ ghi khi server báo lỗi.
      const result = Number(pbGet(header, 5, 0n) || 0);
      if (result !== 0)
        this.logger.log(`Notify: command=${command}, ` +
          `result=${result} (${RESULT_NAMES[result] || "ERROR_?"})`, "CẢNH BÁO");
    }
  }
  // Tên bước chuẩn theo mã lệnh, dùng nhất quán trong log.
  static stepName(command) {
    return { [CMD_LOGIN_PREPARE]: "LoginPrepare (256)", [CMD_LOGIN]: "Login (257)",
             [CMD_SESSION_TOKEN_GET]: "session_token (278)",
             [CMD_USER_INFO_UPDATE]: "UserInfoUpdate (295)" }[command]
      || `Lệnh ${command}`;
  }
  // Không ghi log gửi/nhận ở đây: bước gọi ghi 1 dòng thành công, lỗi
  // ném kèm step/durationMs để handler ghi đúng 1 dòng lỗi.
  async request(command, body, timeoutMs = 30000) {
    const step = GarenaClient.stepName(command);
    const t0 = Date.now();
    if (!this.alive)
      throw new GarenaError("Chưa kết nối TCP tới Garena.", null,
        { step, logMsg: "chưa kết nối TCP", durationMs: 0 });
    const reqId = this._nextId();
    const packet = buildPacket(command, body, reqId);
    const wire = this.sessionKey ? cbcEncrypt(packet, this.sessionKey) : packet;
    const framed = new Uint8Array(4 + wire.length);
    new DataView(framed.buffer).setUint32(0, wire.length, true);
    framed.set(wire, 4);
    const reply = new Promise((resolve) => this.pending.set(reqId, { resolve }));
    try {
      await this.writer.write(framed);
    } catch (e) {
      this.pending.delete(reqId);
      throw new GarenaError(`Kết nối bị đóng, không gửi được ${step}: ${e.message || e}`, null,
        { step, logMsg: "không gửi được, kết nối TCP đã đóng",
          durationMs: Date.now() - t0 });
    }
    const got = await Promise.race([
      reply, new Promise((r) => setTimeout(() => r("timeout"), timeoutMs))]);
    this.pending.delete(reqId);
    if (got === "timeout")
      throw new GarenaError(`Hết thời gian chờ ${step} (${timeoutMs / 1000}s).`, null,
        { step, logMsg: `timeout sau ${timeoutMs / 1000}s`,
          durationMs: Date.now() - t0 });
    if (!got)
      throw new GarenaError("Kết nối bị đóng trong lúc chờ phản hồi.", null,
        { step, logMsg: "kết nối TCP bị đóng", durationMs: Date.now() - t0 });
    const [header, replyBody] = got;
    const result = Number(pbGet(header, 5, 0n) || 0);
    if (result !== 0)
      throw new GarenaError(friendlyResultMessage(result, command), result,
        { step, durationMs: Date.now() - t0 });
    return replyBody;
  }
  async login(account, password, accountType, deviceId, captchaKey = "", captcha = "") {
    let prepData = concat([
      pbUint(1, 0), pbUint(2, accountType), pbBytes(3, account),
      pbUint(4, CLIENT_TYPE), pbUint(5, CLIENT_VERSION),
    ]);
    if (captchaKey) prepData = concat([prepData, pbBytes(7, captchaKey)]);
    if (captcha) prepData = concat([prepData, pbBytes(8, captcha)]);
    if (captcha)
      this.logger.log("LoginPrepare (256): gửi kèm captcha do người dùng nhập");
    const encryptKey = crypto.getRandomValues(new Uint8Array(16));
    const prepReq = concat([pbBytes(1, encryptKey),
                            pbBytes(2, cbcEncrypt(prepData, encryptKey))]);
    const prepT0 = Date.now();
    const reply = pbParse(await this.request(CMD_LOGIN_PREPARE, prepReq));
    const serverKey = pbGet(reply, 1), replyEnc = pbGet(reply, 2);
    if (!serverKey || !replyEnc)
      throw new GarenaError("LoginPrepareReply thiếu encrypt_key/data.", null,
        { step: "LoginPrepare (256)", logMsg: "phản hồi thiếu dữ liệu",
          durationMs: Date.now() - prepT0 });
    const replyPlain = cbcDecrypt(replyEnc, serverKey);
    if (!replyPlain)
      throw new GarenaError("Không giải mã được LoginPrepareReplyData (sai khóa hoặc checksum XTEA).",
        null, { step: "LoginPrepare (256)", logMsg: "không giải mã được phản hồi",
                durationMs: Date.now() - prepT0 });
    const prepReply = pbParse(replyPlain);
    const salt = dec.decode(pbGet(prepReply, 1) || new Uint8Array(0));
    const verifyCode = dec.decode(pbGet(prepReply, 2) || new Uint8Array(0));
    this.logger.timed("LoginPrepare (256) thành công: result=0 (SUCCESS)", prepT0, "", "OK");

    const md5hex = md5Hex(password);
    const inner = await sha256Hex(md5hex + salt);
    const loginKey = (await sha256Bytes(inner + verifyCode)).slice(0, 16);
    this.logger.addSecret(md5hex); this.logger.addSecret(loginKey);

    const loginData = concat([
      pbBytes(1, md5hex), pbUint(2, 0),
      pbBytes(3, pbUint(2, USER_STATUS_MOBILE_ACTIVE)),
      pbBytes(4, deviceId),
    ]);
    const loginT0 = Date.now();
    const loginReply = pbParse(await this.request(
      CMD_LOGIN, pbBytes(1, cbcEncrypt(loginData, loginKey))));
    const loginEnc = pbGet(loginReply, 1);
    if (!loginEnc)
      throw new GarenaError("LoginReply thiếu data.", null,
        { step: "Login (257)", logMsg: "phản hồi thiếu dữ liệu",
          durationMs: Date.now() - loginT0 });
    const loginPlain = cbcDecrypt(loginEnc, loginKey);
    if (!loginPlain)
      throw new GarenaError("Không giải mã được LoginReplyData — có thể sai mật khẩu hoặc công thức suy khóa chưa khớp server.",
        null, { step: "Login (257)", logMsg: "không giải mã được phản hồi",
                durationMs: Date.now() - loginT0 });
    const fields = pbParse(loginPlain);
    this.uid = pbGet(fields, 1); this.sessionKey = pbGet(fields, 2);
    if (!this.uid || !this.sessionKey)
      throw new GarenaError("LoginReplyData thiếu uid/session_key.", null,
        { step: "Login (257)", logMsg: "phản hồi thiếu uid/session_key",
          durationMs: Date.now() - loginT0 });
    this.logger.addSecret(this.sessionKey);
    this.logger.timed(
      `Login (257) thành công: result=0 (SUCCESS), uid=${this.uid}`, loginT0, "", "OK");
  }
  async getSessionToken() {
    const t0 = Date.now();
    const fields = pbParse(await this.request(CMD_SESSION_TOKEN_GET, new Uint8Array(0)));
    const token = pbGet(fields, 1), expiry = pbGet(fields, 2);
    if (!token)
      throw new GarenaError("SessionTokenGetReply không có session_token.", null,
        { step: "session_token (278)", logMsg: "phản hồi thiếu session_token",
          durationMs: Date.now() - t0 });
    this.sessionToken = dec.decode(token);
    this.logger.addSecret(this.sessionToken);
    this.logger.timed("session_token (278) thành công: result=0 (SUCCESS)" +
      (expiry ? `, hết hạn epoch=${expiry}` : ""), t0, "", "OK");
    return this.sessionToken;
  }
  async updateAvatar(serverFilename) {
    // Validate + decodeHex FileName (64 hex -> 32 byte) trước khi gửi 295;
    // FileName sai định dạng thì dừng, không chốt avatar mù.
    const avatarId = avatarIdFromServerFilename(serverFilename);
    const req = concat([pbUint(1, this.uid), pbBytes(3, avatarId)]);
    const t0 = Date.now();
    const fields = pbParse(await this.request(CMD_USER_INFO_UPDATE, req));
    const user = pbGet(fields, 1);
    let avatarIdHex = null;
    if (user) {
      const basic = pbGet(pbParse(user), 1);
      if (basic) {
        const replyAvatarId = pbGet(pbParse(basic), 5);
        if (replyAvatarId) avatarIdHex = toHex(replyAvatarId);
      }
    }
    if (!avatarIdHex || avatarIdHex.length !== 64)
      this.logger.log(
        `UserInfoUpdate (295): avatar_id reply ` +
        `${avatarIdHex ? avatarIdHex.length + " ký tự hex" : "thiếu"} (kỳ vọng 64)`,
        "CẢNH BÁO");
    this.logger.timed("UserInfoUpdate (295) thành công: result=0 (SUCCESS), " +
      `avatar_id gửi 32 byte, reply ${avatarIdHex ? avatarIdHex.length : 0} ký tự hex`,
      t0, "", "OK");
    return avatarIdHex;
  }
}

// ---------------------------------------------------------------- upload HTTP qua TCP socket cổng 80
// (fetch() tới http:// trên Workers không chắc chắn, nên tự viết HTTP/1.1)
export function uploadFilename(md5hex, mainLen) {
  let hexLen = mainLen.toString(16);
  if (hexLen.length > 10) hexLen = hexLen.slice(-10);
  return md5hex + "000000" + hexLen.padStart(10, "0") + "0".repeat(16);
}
const chunkCount = (n) => Math.ceil(n / CHUNK_SIZE);
export function buildUploadForm(uid, token, md5hex, mainLen, tnLen, model) {
  const form = {
    type: "1", from: "3", sender: String(uid), recipient: String(uid),
    token, filename: uploadFilename(md5hex, mainLen),
    chunksize: String(CHUNK_SIZE),
    chunknum: String(chunkCount(mainLen) + (tnLen ? chunkCount(tnLen) : 0)),
    app: "4", os: "1", version: VERSION_NAME, model,
  };
  if (tnLen) form.tn = "_tn";
  return form;
}
// Chẩn đoán response lỗi: số byte + 120 ký tự đầu đã escape (response của
// server upload, không chứa token/mật khẩu).
export function escapeDiag(raw) {
  const text = typeof raw === "string" ? raw : dec.decode(raw.slice(0, 240));
  return text.slice(0, 120).split("").map((c) => {
    if (c === "\r") return "\\r";
    if (c === "\n") return "\\n";
    if (c === "\t") return "\\t";
    const code = c.codePointAt(0);
    return code < 32 || code === 127
      ? "\\x" + code.toString(16).padStart(2, "0") : c;
  }).join("");
}
function httpDiagError(raw, durationMs, label) {
  const bytes = typeof raw === "string" ? enc.encode(raw).length : raw.length;
  return new GarenaError(
    `Phản hồi HTTP không hợp lệ (thiếu header) khi ${label}: ` +
    `nhận ${bytes} byte sau ${durationMs}ms, ` +
    `120 ký tự đầu: "${escapeDiag(raw)}"`,
    null, { retryable: true, logMsg: `phản hồi thiếu header (${bytes} byte)` });
}
export function parseHttpResponse(raw) {
  const sep = raw.indexOf("\r\n\r\n");
  if (sep < 0) throw httpDiagError(raw, 0, "đọc phản hồi");
  const head = raw.slice(0, sep), status = parseInt(head.split(" ")[1], 10);
  let body = raw.slice(sep + 4);
  if (/transfer-encoding:\s*chunked/i.test(head)) {
    let out = "", rest = body;
    for (;;) {
      const eol = rest.indexOf("\r\n");
      const size = parseInt(rest.slice(0, eol), 16);
      if (!size) break;
      out += rest.slice(eol + 2, eol + 2 + size);
      rest = rest.slice(eol + 2 + size + 2);
    }
    body = out;
  } else {
    const m = head.match(/content-length:\s*(\d+)/i);
    if (m) body = body.slice(0, parseInt(m[1], 10));
  }
  return [status, body];
}
// Response đã đủ chưa: header xong + body đủ Content-Length, hoặc chunked
// đã tới chunk 0 và dòng trống kết thúc trailer.
export function httpResponseComplete(raw) {
  let sep = -1;
  for (let i = 0; i + 3 < raw.length; i++)
    if (raw[i] === 13 && raw[i+1] === 10 && raw[i+2] === 13 && raw[i+3] === 10) { sep = i; break; }
  if (sep < 0) return false;
  const head = dec.decode(raw.slice(0, sep));
  const body = raw.slice(sep + 4);
  if (/transfer-encoding:\s*chunked/i.test(head)) {
    let rest = body;
    for (;;) {
      let eol = -1;
      for (let i = 0; i + 1 < rest.length; i++)
        if (rest[i] === 13 && rest[i+1] === 10) { eol = i; break; }
      if (eol < 0) return false;
      const size = parseInt(dec.decode(rest.slice(0, eol)).split(";")[0], 16);
      if (Number.isNaN(size)) return true; // để parser phía trên báo lỗi
      rest = rest.slice(eol + 2);
      if (size === 0) {
        // trailer: các dòng tới dòng trống; tối thiểu là "\r\n"
        if (rest.length >= 2 && rest[0] === 13 && rest[1] === 10) return true;
        const end = dec.decode(rest).indexOf("\r\n\r\n");
        return end >= 0;
      }
      if (rest.length < size + 2) return false;
      rest = rest.slice(size + 2);
    }
  }
  const m = head.match(/content-length:\s*(\d+)/i);
  if (m) return body.length >= parseInt(m[1], 10);
  return false; // không rõ độ dài: đọc tới khi server đóng
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Một lượt HTTP qua TCP socket cổng 80. QUAN TRỌNG: không đóng writer
// (không half-close/FIN) trước khi đọc xong response — một số server đóng
// kết nối không trả lời khi client half-close sớm, gây lỗi chập chờn
// "thiếu header" (log thật 01/01/2027). Đọc tăng dần tới khi đủ
// Content-Length/chunked hoặc server đóng, timeout tổng 20s.
export async function httpExchange(connectFn, headText, body, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? 20000;
  const label = opts.label || "HTTP exchange";
  const t0 = Date.now();
  const socket = connectFn({ hostname: opts.hostname || UPLOAD_HOST, port: 80 },
                           { secureTransport: "off", allowHalfOpen: true });
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  const chunks = [];
  let received = 0;
  try {
    await writer.write(body && body.length ? concat([enc.encode(headText), body])
                                           : enc.encode(headText));
    for (;;) {
      const remaining = timeoutMs - (Date.now() - t0);
      if (remaining <= 0) throw new Error("__http_timeout__");
      let timer;
      const readPromise = reader.read();
      const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("__http_timeout__")), remaining);
      });
      let result;
      try { result = await Promise.race([readPromise, timeoutPromise]); }
      finally { clearTimeout(timer); }
      const { done, value } = result;
      if (done) break; // server đóng: trả những gì đã nhận
      if (value && value.length) { chunks.push(value); received += value.length; }
      if (httpResponseComplete(concat(chunks))) break;
    }
  } catch (e) {
    const raw = concat(chunks);
    const durationMs = Date.now() - t0;
    // Không ghi log chẩn đoán ở đây: withHttpRetry/handler ghi 1 dòng
    // ngắn (logMsg); message đầy đủ vẫn trả cho UI khi thất bại hẳn.
    if (e && e.message === "__http_timeout__") {
      const msg = `Hết thời gian chờ phản hồi HTTP khi ${label}: ` +
        `nhận ${received} byte sau ${durationMs}ms (timeout ${timeoutMs}ms), ` +
        `120 ký tự đầu: "${escapeDiag(raw)}"`;
      throw new GarenaError(msg, null,
        { retryable: true, logMsg: `timeout (${received} byte)` });
    }
    if (e instanceof GarenaError) throw e;
    const msg = `Lỗi kết nối HTTP khi ${label}: ${e && e.message || e} ` +
      `(nhận ${received} byte sau ${durationMs}ms, ` +
      `120 ký tự đầu: "${escapeDiag(raw)}")`;
    throw new GarenaError(msg, null,
      { retryable: true, logMsg: `lỗi kết nối (${received} byte)` });
  } finally {
    try { reader.releaseLock(); } catch {}
    try { writer.releaseLock(); } catch {}
    try { await socket.close(); } catch {}
  }
  const raw = concat(chunks);
  // Rỗng/thiếu header: ném lỗi retryable kèm logMsg ngắn cho dòng retry/lỗi.
  let hasHeader = false;
  for (let i = 0; i + 3 < raw.length; i++)
    if (raw[i] === 13 && raw[i+1] === 10 && raw[i+2] === 13 && raw[i+3] === 10) { hasHeader = true; break; }
  if (!hasHeader) throw httpDiagError(raw, Date.now() - t0, label);
  return raw;
}
// Thử lại tối đa 3 lần (kết nối mới mỗi lần, chờ tăng dần) khi lỗi
// mạng/response rỗng/thiếu header/HTTP 5xx. Lỗi nghiệp vụ ErrorCode rõ
// ràng thì không thử lại. Log mỗi lần thử lại 1 dòng ngắn; label là tên
// bước chuẩn (Upload / Upload chunk 3/8 / preview).
async function withHttpRetry(label, logger, attemptFn, opts = {}) {
  const attempts = opts.attempts ?? 3;
  const delays = opts.delays ?? [300, 700];
  const t0 = Date.now();
  let lastErr;
  for (let i = 1; i <= attempts; i++) {
    try {
      const [status, text] = await attemptFn(i);
      if (status >= 500 && !hasBusinessErrorCode(text)) {
        throw new GarenaError(
          `Server upload trả HTTP ${status} khi ${label}: "${escapeDiag(text)}"`,
          null, { retryable: true, logMsg: `HTTP ${status}`, httpStatus: status });
      }
      return [status, text];
    } catch (e) {
      lastErr = e;
      const retryable = e && e.retryable && !e.business;
      if (!retryable || i === attempts) {
        // Gắn thông tin cho dòng log lỗi duy nhất ở handler.
        if (e && typeof e === "object") {
          e.step = e.step || label;
          e.attempts = i;
          if (e.durationMs == null) e.durationMs = Date.now() - t0;
        }
        throw e;
      }
      const wait = delays[Math.min(i - 1, delays.length - 1)] ?? 300;
      if (logger) logger.log(
        `${label}: ${e.logMsg || e.message}, thử lại ${i + 1}/${attempts} sau ${wait}ms`,
        "CẢNH BÁO");
      await sleep(wait);
    }
  }
  throw lastErr;
}
function hasBusinessErrorCode(text) {
  try {
    const data = JSON.parse(text);
    if (!data || typeof data !== "object") return false;
    const lowered = {};
    for (const [k, v] of Object.entries(data)) lowered[k.toLowerCase()] = v;
    return ![undefined, null, 0, "0", ""].includes(lowered.errorcode);
  } catch { return false; }
}
export async function httpPost(connectFn, path, body, contentType, logger, opts = {}) {
  const head =
    `POST ${path} HTTP/1.1\r\nHost: ${UPLOAD_HOST}\r\n` +
    `Content-Type: ${contentType}\r\nContent-Length: ${body.length}\r\n` +
    `User-Agent: okhttp/3.12.0\r\nAccept-Encoding: identity\r\n` +
    `Connection: close\r\n\r\n`;
  // Không ghi log ở tầng HTTP: bước gọi (xin upload/từng chunk) ghi dòng
  // kết quả chi tiết; chỉ retry/lỗi mới có dòng riêng ở withHttpRetry.
  const label = opts.label || "Upload";
  return withHttpRetry(label, logger, async () => {
    const rawBytes = await httpExchange(connectFn, head, body,
      { label, timeoutMs: opts.timeoutMs, hostname: opts.hostname });
    return parseHttpResponse(dec.decode(rawBytes));
  }, opts);
}
// Parse HTTP response dạng bytes (cho ảnh JPEG nhị phân của /api/preview).
export function parseHttpResponseBytes(raw) {
  let sep = -1;
  for (let i = 0; i + 3 < raw.length; i++)
    if (raw[i] === 13 && raw[i+1] === 10 && raw[i+2] === 13 && raw[i+3] === 10) { sep = i; break; }
  if (sep < 0) throw httpDiagError(raw, 0, "đọc phản hồi preview");
  const head = dec.decode(raw.slice(0, sep));
  const status = parseInt(head.split(" ")[1], 10);
  const headers = {};
  for (const line of head.split("\r\n").slice(1)) {
    const i = line.indexOf(":");
    if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
  }
  let body = raw.slice(sep + 4);
  if (/chunked/i.test(headers["transfer-encoding"] || "")) {
    const parts = []; let rest = body;
    for (;;) {
      let eol = -1;
      for (let i = 0; i + 1 < rest.length; i++)
        if (rest[i] === 13 && rest[i+1] === 10) { eol = i; break; }
      if (eol < 0) break;
      const size = parseInt(dec.decode(rest.slice(0, eol)), 16);
      if (!size) break;
      parts.push(rest.slice(eol + 2, eol + 2 + size));
      rest = rest.slice(eol + 2 + size + 2);
    }
    body = concat(parts);
  } else if (headers["content-length"]) {
    body = body.slice(0, parseInt(headers["content-length"], 10));
  }
  return [status, headers, body];
}
// file id hợp lệ cho preview: chỉ chữ/số/gạch dưới/gạch ngang, không đường dẫn.
export const isValidPreviewFile = (f) =>
  typeof f === "string" && /^[A-Za-z0-9_-]{8,128}$/.test(f);
export async function fetchPreview(connectFn, file, logger, opts = {}) {
  const head =
    `GET /download/${file} HTTP/1.1\r\nHost: ${UPLOAD_HOST}\r\n` +
    `User-Agent: okhttp/3.12.0\r\nAccept-Encoding: identity\r\n` +
    `Connection: close\r\n\r\n`;
  // Cùng cơ chế đọc + retry như upload; withHttpRetry làm việc với
  // [status, text] nên bọc body bytes qua một biến ngoài.
  let parsed = null;
  // Thành công không ghi log ở Worker (frontend ghi 1 dòng preview kèm
  // dung lượng/kích thước); chỉ retry/lỗi mới có dòng riêng.
  await withHttpRetry("preview", logger, async () => {
    const raw = await httpExchange(connectFn, head, null,
      { label: "preview", timeoutMs: opts.timeoutMs });
    parsed = parseHttpResponseBytes(raw);
    return [parsed[0], ""];
  }, opts);
  return parsed;
}
function parseJson(text, step = "Upload", httpStatus = null) {
  let data;
  try { data = JSON.parse(text); }
  catch {
    throw new GarenaError(`Server upload trả dữ liệu không phải JSON: ${text.slice(0, 200)}`,
      null, { step, logMsg: "phản hồi không phải JSON", httpStatus });
  }
  if (data && typeof data === "object") {
    const lowered = {};
    for (const [k, v] of Object.entries(data)) lowered[k.toLowerCase()] = v;
    const err = lowered.errorcode;
    if (![undefined, null, 0, "0", ""].includes(err))
      throw new GarenaError(
        `Server upload báo lỗi: ErrorCode=${err} ErrorStr=${lowered.errorstr} (nguyên văn: ${text.slice(0, 300)})`,
        null, { business: true, step, httpStatus, errorCode: Number(err),
                logMsg: `ErrorCode=${err}${lowered.errorstr ? " " + lowered.errorstr : ""}` });
    return lowered;
  }
  return {};
}
// Log upload chi tiết: form tóm tắt (token redact), phản hồi xin upload,
// từng chunk (thứ tự/tổng, dung lượng, HTTP status, thời lượng) và dòng
// tổng kết kèm FileName server. Retry/lỗi ghi riêng đủ HTTP status và
// số lần thử để chẩn đoán.
// Ghim một IP node upload cho cả lượt (xin task + mọi chunk): task
// upload có thể chỉ tồn tại trên node đã tạo nó; mỗi socket Cloudflare
// có thể ra IP/node khác nhau -> chunk tới node khác báo ErrorCode=11
// "No Such Task" (log thật 19:32 01/01/2027, chunk 1/8). App/local giữ
// nguyên một IP nguồn nên không gặp. Phân giải A record qua DoH, chọn
// IP đầu tiên; lỗi phân giải thì dùng hostname như cũ.
export async function resolveUploadHost(fetchFn = fetch) {
  try {
    const r = await fetchFn(
      `https://cloudflare-dns.com/dns-query?name=${UPLOAD_HOST}&type=A`,
      { headers: { accept: "application/dns-json" } });
    if (!r.ok) return null;
    const data = await r.json();
    for (const a of data.Answer || [])
      if (a.type === 1 && /^\d{1,3}(\.\d{1,3}){3}$/.test(a.data)) return a.data;
  } catch {}
  return null;
}
export async function uploadImages(connectFn, uid, token, main, tn, model, logger, opts = {}) {
  const t0 = Date.now();
  const md5hex = md5Hex(main);
  const form = buildUploadForm(uid, token, md5hex, main.length, tn ? tn.length : 0, model);
  const mainChunks = chunkCount(main.length);
  const tnChunks = tn && tn.length ? chunkCount(tn.length) : 0;
  const shortId = (v) => !v ? "(rỗng)"
    : v.length > 16 ? `${v.slice(0, 8)}…${v.slice(-4)}` : v;
  logger.log(`Upload form: type=${form.type}, from=${form.from}, ` +
    `sender=recipient=${form.sender}, filename MD5=${shortId(md5hex)}, ` +
    `chunksize=${form.chunksize}, chunknum=${form.chunknum} ` +
    `(chính ${main.length} byte/${mainChunks} chunk` +
    (tnChunks ? `, thumbnail ${tn.length} byte/${tnChunks} chunk` : ", không thumbnail") +
    `), app=${form.app}, os=${form.os}, version=${form.version}, model=${form.model}` +
    (form.tn ? `, tn=${form.tn}` : "") + ", token=***");
  // Ghim node upload (nếu được bật từ handler thật) cho mọi kết nối HTTP
  // của lượt này; Host header vẫn là tên miền gốc.
  let uploadHost = null;
  if (opts.pinHost) {
    uploadHost = opts.resolveUploadHost
      ? await opts.resolveUploadHost() : await resolveUploadHost();
    if (uploadHost) logger.log(`Upload node: ${UPLOAD_HOST} -> ${uploadHost} (ghim cho cả lượt)`);
    else logger.log("Upload node: không phân giải được IP, dùng hostname", "CẢNH BÁO");
  }
  const httpOpts = uploadHost ? { hostname: uploadHost } : {};
  const chunkDelays = opts.noSuchTaskDelays ?? [500, 1000, 2000];
  const taskDelays = opts.noSuchTaskTaskDelays ?? [1000, 2500];
  const totalChunks = mainChunks + tnChunks;

  // Một task upload: xin upload -> gửi chunk. ErrorCode=11 "No Such
  // Task" ở chunk: chờ + thử lại chính chunk đó (task có thể chưa sẵn
  // sàng/đồng bộ chậm); vẫn lỗi thì bỏ task, xin task mới và gửi lại từ
  // đầu. Tối đa 3 task, mỗi chunk tối đa 4 lần thử cho lỗi 11.
  for (let taskTry = 1; taskTry <= taskDelays.length + 1; taskTry++) {
    const requestT0 = Date.now();
    const [status, text] = await httpPost(connectFn, "/upload",
      enc.encode(new URLSearchParams(form).toString()),
      "application/x-www-form-urlencoded", logger,
      { label: "Upload", ...httpOpts });
    const result = parseJson(text, "Upload", status);
    const fileExist = [true, 1, "1", "true"].includes(result.fileexist);
    logger.timed(`Upload request: HTTP ${status}, fileExist=${fileExist}, ` +
      `requestID=${shortId(result.requestid || "")}` +
      (result.taskpending !== undefined ? `, taskPending=${result.taskpending}` : "") +
      (result.chunkids !== undefined ? `, chunkIDs=${JSON.stringify(result.chunkids)}` : "") +
      (result.filename ? `, FileName=${result.filename}` : ""),
      requestT0, "", "OK");
    if (fileExist && result.filename) {
      logger.timed(`Upload thành công: file đã tồn tại trên server, ` +
        `FileName=${result.filename}, không cần gửi chunk`, t0, "", "OK");
      return [md5hex, result.filename, result.requestid || ""];
    }
    const requestId = result.requestid;
    if (!requestId)
      throw new GarenaError(`Không có RequestID trong phản hồi upload: ${text.slice(0, 300)}`,
        null, { step: "Upload", logMsg: "phản hồi thiếu RequestID",
                httpStatus: status, durationMs: Date.now() - t0 });

    let finalFilename = "";
    async function sendChunks(data, name, offset) {
      for (let i = 0; i < chunkCount(data.length); i++) {
        const chunk = data.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE);
        const chunkId = offset + i;
        const label = `Upload chunk ${chunkId + 1}/${totalChunks}`;
        const chunkT0 = Date.now();
        for (let attempt = 1; ; attempt++) {
          const boundary = "----GarenaAvatar" +
            toHex(crypto.getRandomValues(new Uint8Array(8)));
          const body = concat([
            enc.encode(`--${boundary}\r\nContent-Disposition: form-data; name="${name}"; ` +
                       `filename="${name}"\r\nContent-Type: multipart/form-data\r\n\r\n`),
            chunk, enc.encode(`\r\n--${boundary}--\r\n`)]);
          const path = `/upload?requestID=${encodeURIComponent(requestId)}&chunkID=${chunkId}`;
          try {
            const [chunkStatus, chunkText] = await httpPost(connectFn, path, body,
              `multipart/form-data; boundary=${boundary}`, logger,
              { label, ...httpOpts });
            const chunkResult = parseJson(chunkText, label, chunkStatus);
            if (chunkResult.filename) finalFilename = chunkResult.filename;
            logger.timed(`${label} (${name}): ${chunk.length} byte, HTTP ${chunkStatus}` +
              (attempt > 1 ? `, sau ${attempt} lần thử` : "") +
              (chunkResult.filename ? `, FileName=${chunkResult.filename}` : ""),
              chunkT0, "", "OK");
            break;
          } catch (e) {
            if (e && e.errorCode === 11 && attempt <= chunkDelays.length) {
              const wait = chunkDelays[attempt - 1];
              logger.log(`${label}: ErrorCode=11 No Such Task, thử lại ` +
                `${attempt + 1}/${chunkDelays.length + 1} sau ${wait}ms`, "CẢNH BÁO");
              await sleep(wait);
              continue;
            }
            throw e;
          }
        }
      }
    }
    try {
      await sendChunks(main, "file", 0);
      if (tn && tn.length) await sendChunks(tn, "_tn", chunkCount(main.length));
    } catch (e) {
      if (e && e.errorCode === 11 && taskTry <= taskDelays.length) {
        const wait = taskDelays[taskTry - 1];
        logger.log(`Upload: task ${shortId(String(requestId))} vẫn báo ` +
          `No Such Task, xin task mới ${taskTry + 1}/${taskDelays.length + 1} sau ${wait}ms`,
          "CẢNH BÁO");
        await sleep(wait);
        continue;
      }
      throw e;
    }
    // FileName thật nằm ở phản hồi chunk cuối (xin upload thường rỗng).
    const serverFilename = finalFilename || result.filename || "";
    logger.timed(`Upload thành công: ${totalChunks} chunk, ` +
      `chính ${main.length} byte` + (tn && tn.length ? `, thumbnail ${tn.length} byte` : "") +
      `, FileName=${serverFilename || "(rỗng)"}`, t0, "", "OK");
    return [md5hex, serverFilename, requestId];
  }
  throw new GarenaError("Upload thất bại: server liên tục báo No Such Task",
    null, { step: "Upload", logMsg: "ErrorCode=11 No Such Task (đã hết lượt thử)",
            durationMs: Date.now() - t0 });
}

// Giao diện (index.html bản sáng), nhúng base64.
const HTML_B64 = "PCFET0NUWVBFIGh0bWw+PGh0bWwgbGFuZz0idmkiPjxoZWFkPjxtZXRhIGNoYXJzZXQ9InV0Zi04Ij48bWV0YSBuYW1lPSJ2aWV3cG9ydCIgY29udGVudD0id2lkdGg9ZGV2aWNlLXdpZHRoLCBpbml0aWFsLXNjYWxlPTEsIHZpZXdwb3J0LWZpdD1jb3ZlciI+PG1ldGEgbmFtZT0idGhlbWUtY29sb3IiIGNvbnRlbnQ9IiNmZmY3ZjEiPjx0aXRsZT5HYXJlbmEgQXZhdGFyIFdlYiDigJQgdXBsb2FkIGNo4buRbmcgduG7oTwvdGl0bGU+IDxzY3JpcHQ+dHJ5e3ZhciB0PWxvY2FsU3RvcmFnZS5nZXRJdGVtKCJ0aGVtZSIpO2lmKHQhPT0iZGFyayImJnQhPT0ibGlnaHQiKXQ9bWF0Y2hNZWRpYSgiKHByZWZlcnMtY29sb3Itc2NoZW1lOiBkYXJrKSIpLm1hdGNoZXM/ImRhcmsiOiJsaWdodCI7ZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50LmRhdGFzZXQudGhlbWU9dDt9Y2F0Y2goZSl7ZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50LmRhdGFzZXQudGhlbWU9ImxpZ2h0Ijt9PC9zY3JpcHQ+IDxzdHlsZT46cm9vdHtjb2xvci1zY2hlbWU6bGlnaHQ7LS1iZzojZjRmN2ZiOy0tY2FyZDojZmZmOy0taW5rOiMxNzIzM2I7LS1tdXRlZDojNjQ3NDhmOy0tbGluZTojZGJlM2VmOy0tYWNjZW50OiNlNjMzMTI7LS1hY2NlbnQyOiNmZjdhNDU7LS1vazojMTU4MDNkOy0tZXJyOiNkMTI0MmY7LS1zdXJmYWNlOiNmYmZjZmU7LS1zdXJmYWNlMjojZjJmNmZjOy0tbGFiZWw6IzMzNDE1YzstLXBsYWNlaG9sZGVyOiM5YWE4YmY7LS1ob3ZlckJvcmRlcjojYjljN2RkOy0tYnRuSG92ZXI6I2YyZjZmYzstLWZpbGVCZzojZmZmOGY1Oy0tZmlsZUJ0bjojMTcyMzNiOy0tcHdCZzojZWVmM2ZhOy0tY3JvcEJnOiNlZWYyZjg7LS1zdGVwQmc6dmFyKC0tc3RlcEJnKTstLXN0ZXBMaW5lOnZhcigtLXN0ZXBMaW5lKTstLW9rQmc6I2U5ZjhlZTstLW9rTGluZTojYjdlNGM1Oy0tZXJyQmc6I2ZkZjBmMDstLWVyckxpbmU6I2YyYjhiODstLWhlcm9MaW5lOnZhcigtLWhlcm9MaW5lKTstLWhlcm9BOnZhcigtLWhlcm9BKTstLWhlcm9COnZhcigtLWhlcm9CKTstLWhlcm9DMTojZmZmOy0taGVyb0MyOiNmZmY3ZjE7LS1oZXJvQzM6I2VlZjVmZjstLWdsb3dBOnZhcigtLWdsb3dBKTstLWdsb3dCOnZhcigtLWdsb3dCKTstLXNoYWRvdzojMWUzYTVmOy0tbG9nb3V0Qmc6dmFyKC0tbG9nb3V0QmcpOy0tbG9nb3V0TGluZTp2YXIoLS1sb2dvdXRMaW5lKTstLWxvZ291dEluazp2YXIoLS1sb2dvdXRJbmspOy0tbG9nQmc6I2ZiZmNmZTstLXN1cHBvcnRIb3ZlcjojZjdmYWZmfWh0bWxbZGF0YS10aGVtZT1kYXJrXXtjb2xvci1zY2hlbWU6ZGFyazstLWJnOiMwZDEzMjA7LS1jYXJkOiMxNjIwMmY7LS1pbms6I2U4ZWVmNzstLW11dGVkOiM5ZGIwYzg7LS1saW5lOiMyYTNhNTA7LS1vazojNGFkZTgwOy0tZXJyOiNmODcxNzE7LS1zdXJmYWNlOiMxMDFhMjk7LS1zdXJmYWNlMjojMWIyOTQwOy0tbGFiZWw6I2MzZDJlNjstLXBsYWNlaG9sZGVyOiM3MTg2YTM7LS1ob3ZlckJvcmRlcjojM2Q1NDc0Oy0tYnRuSG92ZXI6IzFlMmM0MjstLWZpbGVCZzojMWEyMjMzOy0tZmlsZUJ0bjojMmIzZjVjOy0tcHdCZzojMjIzMzRkOy0tY3JvcEJnOiMxMDFhMjk7LS1zdGVwQmc6IzJhMWQyMjstLXN0ZXBMaW5lOiM1YzMyMjY7LS1va0JnOiMxMjMwMWY7LS1va0xpbmU6IzFmNWMzYTstLWVyckJnOiMzYTFhMWU7LS1lcnJMaW5lOiM2ZTJiMzE7LS1oZXJvTGluZTojMmEzYTUwOy0taGVyb0E6IzVjMmQxYTstLWhlcm9COiMxZDMzNTc7LS1oZXJvQzE6IzE2MjAyZjstLWhlcm9DMjojMWEyNDM2Oy0taGVyb0MzOiMxNDI0M2Q7LS1nbG93QTojM2EyMDE1Oy0tZ2xvd0I6IzE2MjgzZjstLXNoYWRvdzojMDAwOy0tbG9nb3V0Qmc6IzFlMmM0MmE2Oy0tbG9nb3V0TGluZTojM2Q0YTYzOy0tbG9nb3V0SW5rOiNmZmI1OWQ7LS1sb2dCZzojMTAxYTI5Oy0tc3VwcG9ydEhvdmVyOiMxZTJjNDJ9Kntib3gtc2l6aW5nOmJvcmRlci1ib3h9aHRtbHstd2Via2l0LXRleHQtc2l6ZS1hZGp1c3Q6MTAwJX1odG1sLGJvZHl7bWF4LXdpZHRoOjEwMCU7b3ZlcmZsb3cteDpjbGlwfWJvZHl7Zm9udC1mYW1pbHk6IlNlZ29lIFVJIixzeXN0ZW0tdWksLWFwcGxlLXN5c3RlbSxCbGlua01hY1N5c3RlbUZvbnQsc2Fucy1zZXJpZjttYXJnaW46MDtjb2xvcjp2YXIoLS1pbmspO2xpbmUtaGVpZ2h0OjEuNTttaW4taGVpZ2h0OjEwMHN2aDtwYWRkaW5nOmNsYW1wKDE0cHgsM3Z3LDMwcHgpIG1heCgxMnB4LGVudihzYWZlLWFyZWEtaW5zZXQtcmlnaHQpKSBjYWxjKDQwcHggKyBlbnYoc2FmZS1hcmVhLWluc2V0LWJvdHRvbSkpIG1heCgxMnB4LGVudihzYWZlLWFyZWEtaW5zZXQtbGVmdCkpO2JhY2tncm91bmQ6cmFkaWFsLWdyYWRpZW50KDkwMHB4IDQyMHB4IGF0IDg4JSAtOTBweCx2YXIoLS1nbG93QSkgMCx0cmFuc3BhcmVudCA2MCUpLHJhZGlhbC1ncmFkaWVudCg4MjBweCA0MjBweCBhdCAtMTIlIDAsdmFyKC0tZ2xvd0IpIDAsdHJhbnNwYXJlbnQgNTUlKSx2YXIoLS1iZyl9LndyYXB7d2lkdGg6MTAwJTttYXgtd2lkdGg6OTgwcHg7bWFyZ2luOjAgYXV0b30uaGVyb3twb3NpdGlvbjpyZWxhdGl2ZTtvdmVyZmxvdzpoaWRkZW47cGFkZGluZzpjbGFtcCgyMnB4LDR2dywzNnB4KTttYXJnaW4tYm90dG9tOjE0cHg7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1oZXJvTGluZSk7Ym9yZGVyLXJhZGl1czpjbGFtcCgyMHB4LDN2dywyOHB4KTtiYWNrZ3JvdW5kOnJhZGlhbC1ncmFkaWVudCg1MjBweCAyNDBweCBhdCA5NCUgLTM1JSx2YXIoLS1oZXJvQSkgMCx0cmFuc3BhcmVudCA2MiUpLHJhZGlhbC1ncmFkaWVudCg0NjBweCAyMzBweCBhdCAtOCUgMTE4JSx2YXIoLS1oZXJvQikgMCx0cmFuc3BhcmVudCA2MCUpLGxpbmVhci1ncmFkaWVudCgxMzVkZWcsdmFyKC0taGVyb0MxKSAwJSx2YXIoLS1oZXJvQzIpIDU2JSx2YXIoLS1oZXJvQzMpIDEwMCUpO2JveC1zaGFkb3c6MCAxOHB4IDQ0cHggIzFlM2E1ZjE0fS5oZXJvVG9we2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOmNsYW1wKDEzcHgsMi41dncsMThweCk7bWluLXdpZHRoOjB9Lmhlcm9UaXRsZXttaW4td2lkdGg6MH0jYnRuTG9nb3V0e21hcmdpbjowO2ZsZXg6bm9uZTttaW4taGVpZ2h0OjQycHg7cGFkZGluZzo5cHggMTZweDtib3JkZXItcmFkaXVzOjk5OXB4O2JhY2tncm91bmQ6dmFyKC0tbG9nb3V0QmcpO2JvcmRlci1jb2xvcjp2YXIoLS1sb2dvdXRMaW5lKTtjb2xvcjp2YXIoLS1sb2dvdXRJbmspO2ZvbnQtc2l6ZToxNHB4O2JveC1zaGFkb3c6MCA0cHggMTRweCAjMWUzYTVmMGQ7YmFja2Ryb3AtZmlsdGVyOmJsdXIoNnB4KX0jYnRuVGhlbWV7bWFyZ2luOjAgMCAwIGF1dG87ZmxleDpub25lO3dpZHRoOjQycHg7aGVpZ2h0OjQycHg7bWluLWhlaWdodDo0MnB4O3BhZGRpbmc6MDtib3JkZXItcmFkaXVzOjUwJTtkaXNwbGF5OmdyaWQ7cGxhY2UtaXRlbXM6Y2VudGVyO2ZvbnQtc2l6ZToxOHB4O2JhY2tncm91bmQ6dmFyKC0tbG9nb3V0QmcpO2JvcmRlci1jb2xvcjp2YXIoLS1sb2dvdXRMaW5lKTtjb2xvcjp2YXIoLS1pbmspO2JveC1zaGFkb3c6MCA0cHggMTRweCAjMWUzYTVmMGQ7YmFja2Ryb3AtZmlsdGVyOmJsdXIoNnB4KX0ubG9nb3twb3NpdGlvbjpyZWxhdGl2ZTt3aWR0aDpjbGFtcCg1MHB4LDh2dyw2MHB4KTtoZWlnaHQ6Y2xhbXAoNTBweCw4dncsNjBweCk7Ym9yZGVyLXJhZGl1czoxOHB4O2ZsZXg6bm9uZTtkaXNwbGF5OmdyaWQ7cGxhY2UtaXRlbXM6Y2VudGVyO292ZXJmbG93OmhpZGRlbjtjb2xvcjojZmZmO2ZvbnQtc2l6ZTpjbGFtcCgyNnB4LDR2dywzMXB4KTtmb250LXdlaWdodDo4NTA7bGV0dGVyLXNwYWNpbmc6LS4wNGVtO3RleHQtc2hhZG93OjAgMXB4IDJweCAjN2MxZDBkNTU7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTQ1ZGVnLCNmZjVhMmUgMCUsdmFyKC0tYWNjZW50KSA0OCUsI2M5MWYwYSAxMDAlKTtib3gtc2hhZG93OjAgMTRweCAyOHB4ICNlNjMzMTIzOCwwIDNweCA4cHggIzE3MjMzYjFmLGluc2V0IDAgMXB4IDAgI2ZmZmZmZjY2fS5sb2dvOjphZnRlcntjb250ZW50OiIiO3Bvc2l0aW9uOmFic29sdXRlO2luc2V0OjA7cG9pbnRlci1ldmVudHM6bm9uZTtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxODBkZWcsI2ZmZmZmZjM4LHRyYW5zcGFyZW50IDQ4JSl9aDF7Zm9udC1zaXplOmNsYW1wKDI4cHgsNXZ3LDQwcHgpO2xpbmUtaGVpZ2h0OjEuMDU7bWFyZ2luOjA7bGV0dGVyLXNwYWNpbmc6LS4wNDVlbTt3aGl0ZS1zcGFjZTpub3dyYXB9Lmhlcm9UaXRsZXtmbGV4OjEgMSBhdXRvfWgye2ZvbnQtc2l6ZToxN3B4O2xpbmUtaGVpZ2h0OjEuMzttYXJnaW46MCAwIDhweDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDoxMHB4fS5zdGVwe3dpZHRoOjI3cHg7aGVpZ2h0OjI3cHg7Ym9yZGVyLXJhZGl1czo1MCU7ZmxleDpub25lO2Rpc3BsYXk6Z3JpZDtwbGFjZS1pdGVtczpjZW50ZXI7YmFja2dyb3VuZDp2YXIoLS1zdGVwQmcpO2NvbG9yOnZhcigtLWFjY2VudCk7Zm9udC1zaXplOjE0cHg7Zm9udC13ZWlnaHQ6ODAwO2JvcmRlcjoxcHggc29saWQgdmFyKC0tc3RlcExpbmUpfS5jYXJke2JhY2tncm91bmQ6dmFyKC0tY2FyZCk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtib3JkZXItcmFkaXVzOjIwcHg7cGFkZGluZzpjbGFtcCgxNnB4LDN2dywyNHB4KTttYXJnaW46MTRweCAwO2JveC1zaGFkb3c6MCAxMHB4IDMwcHggIzFlM2E1ZjBmfS5jYXJkRGVzY3tjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjE0cHg7bWFyZ2luOjAgMCAxNnB4fWxhYmVse2Rpc3BsYXk6YmxvY2s7bWFyZ2luOjAgMCA2cHg7Zm9udC1zaXplOjEzcHg7Zm9udC13ZWlnaHQ6NjUwO2NvbG9yOnZhcigtLWxhYmVsKX1pbnB1dCxzZWxlY3R7d2lkdGg6MTAwJTttaW4td2lkdGg6MDttaW4taGVpZ2h0OjQ4cHg7aGVpZ2h0OjQ4cHg7cGFkZGluZzowIDEzcHg7Ym9yZGVyLXJhZGl1czoxM3B4O2JvcmRlcjoxLjVweCBzb2xpZCB2YXIoLS1saW5lKTtiYWNrZ3JvdW5kOnZhcigtLXN1cmZhY2UpO2NvbG9yOnZhcigtLWluayk7Zm9udDppbmhlcml0O2ZvbnQtc2l6ZToxNnB4O291dGxpbmU6bm9uZTt0cmFuc2l0aW9uOmJvcmRlci1jb2xvciAuMTVzLGJveC1zaGFkb3cgLjE1cyxiYWNrZ3JvdW5kIC4xNXN9aW5wdXQ6OnBsYWNlaG9sZGVye2NvbG9yOnZhcigtLXBsYWNlaG9sZGVyKX1pbnB1dDpmb2N1cyxzZWxlY3Q6Zm9jdXN7Ym9yZGVyLWNvbG9yOnZhcigtLWFjY2VudDIpO2JhY2tncm91bmQ6dmFyKC0tY2FyZCk7Ym94LXNoYWRvdzowIDAgMCA0cHggI2ZmN2E0NTIyfWlucHV0W3R5cGU9ZmlsZV17aGVpZ2h0OmF1dG87bWluLWhlaWdodDo1NnB4O3BhZGRpbmc6MTBweCAxMnB4O2JvcmRlci1zdHlsZTpkYXNoZWQ7YmFja2dyb3VuZDp2YXIoLS1maWxlQmcpO2N1cnNvcjpwb2ludGVyO2ZvbnQtc2l6ZToxNHB4fWlucHV0W3R5cGU9ZmlsZV06OmZpbGUtc2VsZWN0b3ItYnV0dG9ue21pbi1oZWlnaHQ6NDBweDttYXJnaW4tcmlnaHQ6MTJweDtwYWRkaW5nOjhweCAxNHB4O2JvcmRlcjowO2JvcmRlci1yYWRpdXM6MTBweDtiYWNrZ3JvdW5kOnZhcigtLWZpbGVCdG4pO2NvbG9yOiNmZmY7Zm9udDppbmhlcml0O2ZvbnQtc2l6ZToxNHB4O2ZvbnQtd2VpZ2h0OjY1MDtjdXJzb3I6cG9pbnRlcn1pbnB1dFt0eXBlPXJhbmdlXXtoZWlnaHQ6NDhweDttaW4taGVpZ2h0OjQ4cHg7cGFkZGluZzowO2JvcmRlcjowO2JhY2tncm91bmQ6dHJhbnNwYXJlbnQ7YWNjZW50LWNvbG9yOnZhcigtLWFjY2VudCk7Y3Vyc29yOnBvaW50ZXI7Ym94LXNoYWRvdzpub25lfS5yb3d7ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczpyZXBlYXQoYXV0by1maXQsbWlubWF4KG1pbigxMDAlLDE5MHB4KSwxZnIpKTtnYXA6MTRweH0ubG9naW5Sb3d7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOm1pbm1heCgwLDFmcikgbWlubWF4KDAsMWZyKX1idXR0b257bWluLWhlaWdodDo0OHB4O3BhZGRpbmc6MTFweCAxOHB4O2JvcmRlci1yYWRpdXM6MTNweDtib3JkZXI6MS41cHggc29saWQgdmFyKC0tbGluZSk7YmFja2dyb3VuZDp2YXIoLS1jYXJkKTtjb2xvcjp2YXIoLS1pbmspO2N1cnNvcjpwb2ludGVyO2ZvbnQ6aW5oZXJpdDtmb250LXNpemU6MTVweDtmb250LXdlaWdodDo2NTA7bWFyZ2luOjE0cHggOHB4IDAgMDt0cmFuc2l0aW9uOnRyYW5zZm9ybSAuMXMsYm94LXNoYWRvdyAuMTVzLGJhY2tncm91bmQgLjE1cyxib3JkZXItY29sb3IgLjE1c31idXR0b246YWN0aXZlOm5vdCg6ZGlzYWJsZWQpe3RyYW5zZm9ybTp0cmFuc2xhdGVZKDFweCl9YnV0dG9uLnByaW1hcnl7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLHZhcigtLWFjY2VudCksdmFyKC0tYWNjZW50MikpO2NvbG9yOiNmZmY7Ym9yZGVyLWNvbG9yOnRyYW5zcGFyZW50O3BhZGRpbmc6MTNweCAyNHB4O2JveC1zaGFkb3c6MCAxMHB4IDIycHggI2U2MzMxMjM4fWJ1dHRvbjpkaXNhYmxlZHtvcGFjaXR5Oi41ODtjdXJzb3I6d2FpdH1AbWVkaWEgKGhvdmVyOmhvdmVyKXtpbnB1dDpob3ZlcixzZWxlY3Q6aG92ZXJ7Ym9yZGVyLWNvbG9yOnZhcigtLWhvdmVyQm9yZGVyKX1idXR0b246aG92ZXI6bm90KDpkaXNhYmxlZCl7YmFja2dyb3VuZDp2YXIoLS1idG5Ib3Zlcik7Ym94LXNoYWRvdzowIDZweCAxNnB4ICMxZTNhNWYxNH1idXR0b24ucHJpbWFyeTpob3Zlcjpub3QoOmRpc2FibGVkKXtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsI2YwM2ExNiwjZmY4NjUyKX19YnV0dG9uOmZvY3VzLXZpc2libGUsaW5wdXQ6Zm9jdXMtdmlzaWJsZSxzZWxlY3Q6Zm9jdXMtdmlzaWJsZSxzdW1tYXJ5OmZvY3VzLXZpc2libGV7b3V0bGluZTozcHggc29saWQgI2ZmN2E0NTU1O291dGxpbmUtb2Zmc2V0OjJweH0ucHdXcmFwe3Bvc2l0aW9uOnJlbGF0aXZlfS5wd1dyYXAgaW5wdXR7cGFkZGluZy1yaWdodDo3NnB4fS5wd1RvZ2dsZXtwb3NpdGlvbjphYnNvbHV0ZTtyaWdodDo2cHg7dG9wOjUwJTt0cmFuc2Zvcm06dHJhbnNsYXRlWSgtNTAlKTttYXJnaW46MDttaW4taGVpZ2h0OjM4cHg7bWluLXdpZHRoOjU4cHg7cGFkZGluZzo3cHggMTBweDtib3JkZXI6MDtiYWNrZ3JvdW5kOnZhcigtLXB3QmcpO2JvcmRlci1yYWRpdXM6MTBweDtmb250LXNpemU6MTNweH0ucHdUb2dnbGU6YWN0aXZlOm5vdCg6ZGlzYWJsZWQpe3RyYW5zZm9ybTp0cmFuc2xhdGVZKC01MCUpfSNjYXB0Y2hhQm94e21hcmdpbi10b3A6MTZweH0jY2FwdGNoYUltZ3tkaXNwbGF5OmJsb2NrO21heC13aWR0aDoxMDAlO2hlaWdodDphdXRvO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLXJhZGl1czoxMHB4O2JhY2tncm91bmQ6I2ZmZjttYXJnaW46NnB4IDAgMTBweH0jdHVybnN0aWxlQm94e21hcmdpbi10b3A6MTZweDttYXgtd2lkdGg6MTAwJTtvdmVyZmxvdzpoaWRkZW59I3R1cm5zdGlsZVdpZGdldHttaW4taGVpZ2h0OjY1cHg7bWF4LXdpZHRoOjEwMCV9I3R1cm5zdGlsZVdpZGdldCBpZnJhbWV7bWF4LXdpZHRoOjEwMCV9I2xvZ2luU3RhdGUsI3VwbG9hZFN0YXRle2Rpc3BsYXk6aW5saW5lLWJsb2NrO21heC13aWR0aDoxMDAlO21hcmdpbi10b3A6MTRweDt2ZXJ0aWNhbC1hbGlnbjptaWRkbGU7b3ZlcmZsb3ctd3JhcDphbnl3aGVyZX0jbG9naW5TdGF0ZTplbXB0eSwjdXBsb2FkU3RhdGU6ZW1wdHl7ZGlzcGxheTpub25lfS5va3tjb2xvcjp2YXIoLS1vayk7Zm9udC13ZWlnaHQ6NzAwfS5lcnJ7Y29sb3I6dmFyKC0tZXJyKTtmb250LXdlaWdodDo3MDB9I2xvZ2luU3RhdGUgLm9rLCN1cGxvYWRTdGF0ZSAub2t7YmFja2dyb3VuZDp2YXIoLS1va0JnKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLW9rTGluZSk7Ym9yZGVyLXJhZGl1czo5OTlweDtwYWRkaW5nOjhweCAxMnB4O2Rpc3BsYXk6aW5saW5lLWJsb2NrfSNsb2dpblN0YXRlIC5lcnIsI3VwbG9hZFN0YXRlIC5lcnJ7YmFja2dyb3VuZDp2YXIoLS1lcnJCZyk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1lcnJMaW5lKTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzo4cHggMTJweDtkaXNwbGF5OmlubGluZS1ibG9ja31idXR0b24uYnVzeXtwb2ludGVyLWV2ZW50czpub25lfWJ1dHRvbi5idXN5OjphZnRlcntjb250ZW50OiIiO2Rpc3BsYXk6aW5saW5lLWJsb2NrO3dpZHRoOjE0cHg7aGVpZ2h0OjE0cHg7bWFyZ2luLWxlZnQ6OXB4O3ZlcnRpY2FsLWFsaWduOi0ycHg7Ym9yZGVyOjJweCBzb2xpZCBjdXJyZW50Q29sb3I7Ym9yZGVyLXRvcC1jb2xvcjp0cmFuc3BhcmVudDtib3JkZXItcmFkaXVzOjUwJTthbmltYXRpb246c3BpbiAuN3MgbGluZWFyIGluZmluaXRlfUBrZXlmcmFtZXMgc3Bpbnt0b3t0cmFuc2Zvcm06cm90YXRlKDM2MGRlZyl9fS5jcm9wUm93e2Rpc3BsYXk6Z3JpZDtncmlkLXRlbXBsYXRlLWNvbHVtbnM6bWlubWF4KDMyMHB4LDQyMHB4KSBtaW5tYXgoMCwxZnIpO2dhcDpjbGFtcCgxNnB4LDN2dywyNnB4KTthbGlnbi1pdGVtczpzdGFydDttYXJnaW4tdG9wOjE2cHh9I2Nyb3BXcmFwe3Bvc2l0aW9uOnJlbGF0aXZlO3dpZHRoOjEwMCU7bWF4LXdpZHRoOjQyMHB4O2FzcGVjdC1yYXRpbzoxO2JvcmRlci1yYWRpdXM6MDtvdmVyZmxvdzpoaWRkZW47dG91Y2gtYWN0aW9uOm5vbmU7YmFja2dyb3VuZDp2YXIoLS1jcm9wQmcpO2JvcmRlcjoxLjVweCBzb2xpZCB2YXIoLS1saW5lKX0jY3JvcHt3aWR0aDoxMDAlO2hlaWdodDoxMDAlO2Rpc3BsYXk6YmxvY2s7Y3Vyc29yOmdyYWJ9I2Nyb3A6YWN0aXZle2N1cnNvcjpncmFiYmluZ30uY3JvcFNpZGV7bWluLXdpZHRoOjA7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtnYXA6MTJweH0uY3JvcFNpZGUgLnJvd3tncmlkLXRlbXBsYXRlLWNvbHVtbnM6cmVwZWF0KDIsbWlubWF4KDAsMWZyKSl9c21hbGx7Y29sb3I6dmFyKC0tbXV0ZWQpfSNzaXplc3tiYWNrZ3JvdW5kOnZhcigtLXN1cmZhY2UyKTtib3JkZXItcmFkaXVzOjExcHg7cGFkZGluZzoxMHB4IDEycHg7Zm9udC1zaXplOjE0cHg7b3ZlcmZsb3ctd3JhcDphbnl3aGVyZX0jc2l6ZXM6ZW1wdHl7ZGlzcGxheTpub25lfWRldGFpbHMucXVhbGl0eXttYXJnaW4tdG9wOjJweH1kZXRhaWxzLnF1YWxpdHkgc3VtbWFyeXttaW4taGVpZ2h0OjQ0cHg7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtjdXJzb3I6cG9pbnRlcjtmb250LXdlaWdodDo3MDA7Y29sb3I6dmFyKC0tbGFiZWwpO3BhZGRpbmc6OHB4IDB9YXtjb2xvcjp2YXIoLS1hY2NlbnQpfSNsb2dWaWV3IGgxe21hcmdpbjo0cHggMCAxNHB4fS5sb2dBY3Rpb25ze2Rpc3BsYXk6ZmxleDtmbGV4LXdyYXA6d3JhcDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjEwcHg7bWFyZ2luLWJvdHRvbToxNHB4fS5sb2dBY3Rpb25zIGJ1dHRvbnttYXJnaW46MH0jbG9nU3RhdGV7b3ZlcmZsb3ctd3JhcDphbnl3aGVyZX0jbG9nUHJle3doaXRlLXNwYWNlOnByZS13cmFwO292ZXJmbG93LXdyYXA6YW55d2hlcmU7d29yZC1icmVhazpicmVhay13b3JkO2JhY2tncm91bmQ6dmFyKC0tc3VyZmFjZSk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtib3JkZXItcmFkaXVzOjE0cHg7cGFkZGluZzoxNHB4O21hcmdpbjowO21heC13aWR0aDoxMDAlO292ZXJmbG93LXg6YXV0bztmb250OjEyLjVweC8xLjY1IHVpLW1vbm9zcGFjZSxDb25zb2xhcyxtb25vc3BhY2U7Y29sb3I6dmFyKC0tbGFiZWwpfUBtZWRpYSAobWF4LXdpZHRoOjg2MHB4KXsuY3JvcFJvd3tncmlkLXRlbXBsYXRlLWNvbHVtbnM6bWlubWF4KDMwMHB4LDM4MHB4KSBtaW5tYXgoMCwxZnIpfX1AbWVkaWEgKG1heC13aWR0aDo3MDBweCl7LmNhcmR7Ym9yZGVyLXJhZGl1czoxN3B4fS5sb2dpblJvd3tncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyfS5jcm9wUm93e2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnJ9I2Nyb3BXcmFwe3dpZHRoOm1pbigxMDAlLDQ0MHB4KTttYXJnaW46MCBhdXRvfS5jcm9wU2lkZXt3aWR0aDoxMDAlfSNidG5Mb2dpbiwjYnRuVXBsb2FkLCNidG5FeHBvcnRMb2d7d2lkdGg6MTAwJTttYXJnaW4tcmlnaHQ6MH0jbG9naW5TdGF0ZSwjdXBsb2FkU3RhdGV7ZGlzcGxheTpibG9ja30ubG9nQWN0aW9uc3tkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjFmciAxZnJ9LmxvZ0FjdGlvbnMgI2J0bkxvZ0JhY2t7Z3JpZC1jb2x1bW46MS8tMX0jbG9nU3RhdGV7Z3JpZC1jb2x1bW46MS8tMX19QG1lZGlhIChtYXgtd2lkdGg6NDMwcHgpe2JvZHl7cGFkZGluZy1sZWZ0Om1heCgxMHB4LGVudihzYWZlLWFyZWEtaW5zZXQtbGVmdCkpO3BhZGRpbmctcmlnaHQ6bWF4KDEwcHgsZW52KHNhZmUtYXJlYS1pbnNldC1yaWdodCkpfS5oZXJve3BhZGRpbmc6MjBweCAxNnB4fS5oZXJvVG9we2dhcDo4cHh9LmxvZ297d2lkdGg6NDJweDtoZWlnaHQ6NDJweDtib3JkZXItcmFkaXVzOjE0cHg7Zm9udC1zaXplOjIzcHh9aDF7Zm9udC1zaXplOmNsYW1wKDIwcHgsNS42dncsMjVweCl9I2J0blRoZW1le3dpZHRoOjM2cHg7aGVpZ2h0OjM2cHg7bWluLWhlaWdodDozNnB4O2ZvbnQtc2l6ZToxNnB4fSNidG5Mb2dvdXR7cGFkZGluZzo3cHggMTFweDtmb250LXNpemU6MTNweDttaW4taGVpZ2h0OjM4cHh9LmNhcmR7cGFkZGluZzoxNnB4fS5jcm9wU2lkZSAucm93e2dhcDoxMHB4fWlucHV0W3R5cGU9ZmlsZV17cGFkZGluZzo5cHh9aW5wdXRbdHlwZT1maWxlXTo6ZmlsZS1zZWxlY3Rvci1idXR0b257bWFyZ2luLXJpZ2h0OjlweDtwYWRkaW5nOjhweCAxMXB4fSN0dXJuc3RpbGVXaWRnZXR7dHJhbnNmb3JtLW9yaWdpbjpsZWZ0IHRvcH19QG1lZGlhIChtYXgtd2lkdGg6MzgwcHgpeyN0dXJuc3RpbGVXaWRnZXR7dHJhbnNmb3JtOnNjYWxlKC45KTt3aWR0aDozMDBweDtoZWlnaHQ6NTlweH0uY3JvcFNpZGUgLnJvd3tncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyIDFmcn1oMntmb250LXNpemU6MTZweH0uaGVyb1RvcHtnYXA6NnB4fS5sb2dve3dpZHRoOjM4cHg7aGVpZ2h0OjM4cHg7Ym9yZGVyLXJhZGl1czoxMnB4O2ZvbnQtc2l6ZToyMXB4fWgxe2ZvbnQtc2l6ZToxOXB4fSNidG5UaGVtZXt3aWR0aDozMnB4O2hlaWdodDozMnB4O21pbi1oZWlnaHQ6MzJweDtmb250LXNpemU6MTVweH0jYnRuTG9nb3V0e3BhZGRpbmc6NnB4IDlweDtmb250LXNpemU6MTJweDttaW4taGVpZ2h0OjM0cHh9fUBtZWRpYSAobWluLXdpZHRoOjExMDBweCl7LndyYXB7bWF4LXdpZHRoOjEwMjBweH0uY2FyZHtwYWRkaW5nOjI2cHh9I2J0blVwbG9hZHttaW4td2lkdGg6MjYwcHh9fS5zdXBwb3J0e2Rpc3BsYXk6ZmxleDtmbGV4LXdyYXA6d3JhcDtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2dhcDoxMHB4O21hcmdpbjoxOHB4IDAgMnB4fS5zdXBwb3J0IGF7bWluLWhlaWdodDo0OHB4O2Rpc3BsYXk6aW5saW5lLWZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo5cHg7cGFkZGluZzoxMHB4IDE4cHg7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtib3JkZXItcmFkaXVzOjk5OXB4O2JhY2tncm91bmQ6dmFyKC0tY2FyZCk7Y29sb3I6dmFyKC0taW5rKTtmb250LXdlaWdodDo3MDA7dGV4dC1kZWNvcmF0aW9uOm5vbmU7Ym94LXNoYWRvdzowIDZweCAxOHB4ICMxZTNhNWYwZDt0cmFuc2l0aW9uOnRyYW5zZm9ybSAuMXMsYm94LXNoYWRvdyAuMTVzLGJhY2tncm91bmQgLjE1cyxib3JkZXItY29sb3IgLjE1c30uc3VwcG9ydCBhOmFjdGl2ZXt0cmFuc2Zvcm06dHJhbnNsYXRlWSgxcHgpfS5zdXBwb3J0IHN2Z3t3aWR0aDoyMXB4O2hlaWdodDoyMXB4O2ZsZXg6bm9uZX0uc3VwcG9ydCAudGd7Y29sb3I6IzIyOWVkOX0uc3VwcG9ydCAuaWd7Y29sb3I6I2Q2Mjk3Nn1AbWVkaWEgKGhvdmVyOmhvdmVyKXsuc3VwcG9ydCBhOmhvdmVye2JhY2tncm91bmQ6dmFyKC0tc3VwcG9ydEhvdmVyKTtib3JkZXItY29sb3I6dmFyKC0taG92ZXJCb3JkZXIpO2JveC1zaGFkb3c6MCA4cHggMjBweCAjMWUzYTVmMTZ9fUBtZWRpYSAobWF4LXdpZHRoOjQzMHB4KXsuc3VwcG9ydCBhe2ZsZXg6MSAxIDA7anVzdGlmeS1jb250ZW50OmNlbnRlcjtwYWRkaW5nOjEwcHggMTJweH19QG1lZGlhIChwcmVmZXJzLXJlZHVjZWQtbW90aW9uOnJlZHVjZSl7KiwqOjpiZWZvcmUsKjo6YWZ0ZXJ7YW5pbWF0aW9uLWR1cmF0aW9uOi4wMW1zICFpbXBvcnRhbnQ7YW5pbWF0aW9uLWl0ZXJhdGlvbi1jb3VudDoxICFpbXBvcnRhbnQ7dHJhbnNpdGlvbi1kdXJhdGlvbjouMDFtcyAhaW1wb3J0YW50fX08L3N0eWxlPiA8L2hlYWQ+PGJvZHk+PGRpdiBjbGFzcz0id3JhcCI+PGRpdiBpZD0ibWFpblZpZXciPjxoZWFkZXIgY2xhc3M9Imhlcm8iPjxkaXYgY2xhc3M9Imhlcm9Ub3AiPjxkaXYgY2xhc3M9ImxvZ28iIGFyaWEtaGlkZGVuPSJ0cnVlIj5HPC9kaXY+PGRpdiBjbGFzcz0iaGVyb1RpdGxlIj48aDE+R2FyZW5hIEF2YXRhcjwvaDE+PC9kaXY+PGJ1dHRvbiBpZD0iYnRuVGhlbWUiIHR5cGU9ImJ1dHRvbiIgYXJpYS1sYWJlbD0iQ2h1eeG7g24gZ2lhbyBkaeG7h24gc8OhbmcvdOG7kWkiIHRpdGxlPSJTw6FuZyAvIHThu5FpIj7imL48L2J1dHRvbj48YnV0dG9uIGlkPSJidG5Mb2dvdXQiIHN0eWxlPSJkaXNwbGF5Om5vbmUiPsSQxINuZyB4deG6pXQ8L2J1dHRvbj48L2Rpdj48L2hlYWRlcj48ZGl2IGNsYXNzPSJjYXJkIj48aDI+PHNwYW4gY2xhc3M9InN0ZXAiPjE8L3NwYW4+xJDEg25nIG5o4bqtcCBHYXJlbmE8L2gyPjxkaXYgaWQ9ImxvZ2luRm9ybSI+PGRpdiBjbGFzcz0icm93IGxvZ2luUm93Ij48ZGl2PjxsYWJlbCBmb3I9ImFjY291bnQiPlTDoGkga2hv4bqjbjwvbGFiZWw+PGlucHV0IGlkPSJhY2NvdW50IiBhdXRvY29tcGxldGU9InVzZXJuYW1lIiBhdXRvY2FwaXRhbGl6ZT0ibm9uZSIgc3BlbGxjaGVjaz0iZmFsc2UiIHBsYWNlaG9sZGVyPSJVc2VybmFtZSwgZW1haWwgaG/hurdjIHPhu5EgxJFp4buHbiB0aG/huqFpIj48L2Rpdj48ZGl2PjxsYWJlbCBmb3I9InBhc3N3b3JkIj5N4bqtdCBraOG6qXU8L2xhYmVsPjxkaXYgY2xhc3M9InB3V3JhcCI+PGlucHV0IGlkPSJwYXNzd29yZCIgdHlwZT0icGFzc3dvcmQiIGF1dG9jb21wbGV0ZT0iY3VycmVudC1wYXNzd29yZCIgcGxhY2Vob2xkZXI9Ik5o4bqtcCBt4bqtdCBraOG6qXUgR2FyZW5hIj48YnV0dG9uIHR5cGU9ImJ1dHRvbiIgaWQ9ImJ0blRvZ2dsZVBhc3N3b3JkIiBjbGFzcz0icHdUb2dnbGUiIGFyaWEtbGFiZWw9Ikhp4buHbiBt4bqtdCBraOG6qXUiIGFyaWEtcHJlc3NlZD0iZmFsc2UiPkhp4buHbjwvYnV0dG9uPjwvZGl2PjwvZGl2PjwvZGl2PjxidXR0b24gaWQ9ImJ0bkxvZ2luIj7EkMSDbmcgbmjhuq1wPC9idXR0b24+PC9kaXY+PGRpdiBpZD0iY2FwdGNoYUJveCIgc3R5bGU9ImRpc3BsYXk6bm9uZSI+PGxhYmVsIGZvcj0iY2FwdGNoYSI+U2VydmVyIHnDqnUgY+G6p3UgY2FwdGNoYSDigJQgbmjhuq1wIG3DoyB0cm9uZyDhuqNuaDo8L2xhYmVsPjxpbWcgaWQ9ImNhcHRjaGFJbWciIGFsdD0iY2FwdGNoYSIgc3R5bGU9ImRpc3BsYXk6YmxvY2s7bWFyZ2luOjZweCAwO2JhY2tncm91bmQ6I2ZmZiI+PGlucHV0IGlkPSJjYXB0Y2hhIiBwbGFjZWhvbGRlcj0iTcOjIGNhcHRjaGEiPjxzbWFsbD7huqJuaCB04bqjaSB0cuG7sWMgdGnhur9wIHThu6sgY2FwdGNoYS5nYXJlbmEuY29tLiBO4bq/dSDhuqNuaCBraMO0bmcgaGnhu4duLCB0aOG7rSBs4bqhaSDEkeG7gyBs4bqleSBtw6MgbeG7m2kuPC9zbWFsbD48L2Rpdj48ZGl2IGlkPSJ0dXJuc3RpbGVCb3giIHN0eWxlPSJkaXNwbGF5Om5vbmUiPjxkaXYgaWQ9InR1cm5zdGlsZVdpZGdldCI+PC9kaXY+PC9kaXY+PHNwYW4gaWQ9ImxvZ2luU3RhdGUiIGFyaWEtbGl2ZT0icG9saXRlIj48L3NwYW4+PC9kaXY+PGRpdiBjbGFzcz0iY2FyZCI+PGgyPjxzcGFuIGNsYXNzPSJzdGVwIj4yPC9zcGFuPkNo4buNbiAmYW1wOyBjxINuIOG6o25oIHZ1w7RuZzwvaDI+PHAgY2xhc3M9ImNhcmREZXNjIj5DaOG7jW4g4bqjbmggcsO1IG7DqXQgbmjhuqV0IGLhuqFuIGPDsy4gS8OpbyDhuqNuaCDEkeG7gyBjxINuIHbhu4sgdHLDrSwgZMO5bmcgdGhhbmggem9vbSDEkeG7gyBwaMOzbmcgdG8uPC9wPjxsYWJlbCBmb3I9ImZpbGUiPuG6om5oIGF2YXRhcjwvbGFiZWw+PGlucHV0IHR5cGU9ImZpbGUiIGlkPSJmaWxlIiBhY2NlcHQ9ImltYWdlLyoiPjxkaXYgY2xhc3M9ImNyb3BSb3ciPjxkaXYgaWQ9ImNyb3BXcmFwIj48Y2FudmFzIGlkPSJjcm9wIiB3aWR0aD0iNzIwIiBoZWlnaHQ9IjcyMCI+PC9jYW52YXM+PC9kaXY+PGRpdiBjbGFzcz0iY3JvcFNpZGUiPjxkaXY+PGxhYmVsIGZvcj0iem9vbSI+Wm9vbTwvbGFiZWw+PGlucHV0IHR5cGU9InJhbmdlIiBpZD0iem9vbSIgbWluPSIxIiBtYXg9IjQiIHN0ZXA9IjAuMDEiIHZhbHVlPSIxIj48c21hbGw+S8OpbyDhuqNuaCDEkeG7gyBjxINuIHbhu4sgdHLDrSwgbMSDbiBjaHXhu5l0IC8gdGhhbmggdHLGsOG7o3QgxJHhu4Mgem9vbS48L3NtYWxsPjwvZGl2PjxkaXYgaWQ9InNpemVzIj48L2Rpdj48ZGV0YWlscyBjbGFzcz0icXVhbGl0eSI+PHN1bW1hcnk+VMO5eSBjaOG7iW5oIGNo4bqldCBsxrDhu6NuZyAoa2jDtG5nIGLhuq90IGJ14buZYyk8L3N1bW1hcnk+PGRpdiBjbGFzcz0icm93Ij48ZGl2PjxsYWJlbCBmb3I9Im1haW5TaXplIj7huqJuaCBjaMOtbmg6IGPhuqFuaCAocHgpPC9sYWJlbD48aW5wdXQgdHlwZT0ibnVtYmVyIiBpZD0ibWFpblNpemUiIHZhbHVlPSI5NjAiIG1pbj0iMTYwIiBtYXg9IjIwNDgiPjwvZGl2PjxkaXY+PGxhYmVsIGZvcj0ibWFpblEiPuG6om5oIGNow61uaDogSlBFRyBxdWFsaXR5PC9sYWJlbD48aW5wdXQgdHlwZT0ibnVtYmVyIiBpZD0ibWFpblEiIHZhbHVlPSI5NSIgbWluPSI4MCIgbWF4PSIxMDAiPjwvZGl2PjxkaXY+PGxhYmVsIGZvcj0idG5TaXplIj5UaHVtYm5haWw6IGPhuqFuaCAocHgpPC9sYWJlbD48aW5wdXQgdHlwZT0ibnVtYmVyIiBpZD0idG5TaXplIiB2YWx1ZT0iNDgwIiBtaW49IjgwIiBtYXg9IjEwMjQiPjwvZGl2PjxkaXY+PGxhYmVsIGZvcj0idG5RIj5UaHVtYm5haWw6IEpQRUcgcXVhbGl0eTwvbGFiZWw+PGlucHV0IHR5cGU9Im51bWJlciIgaWQ9InRuUSIgdmFsdWU9IjkyIiBtaW49IjgwIiBtYXg9IjEwMCI+PC9kaXY+PC9kaXY+PHNtYWxsPk3hurdjIMSR4buLbmggxJHDoyBuw6l0IGjGoW4gYXBwIGfhu5FjICg5NjAgcTk1ICsgdGh1bWJuYWlsIDQ4MCBxOTIsIHNvIHbhu5tpIDk2MCBxODAgKyB0aHVtYm5haWwgfjE2MCBxODUpLiBDaOG7kW5nIHbhu6EgKyBsw6BtIG7DqXQgdOG7sSDEkeG7mW5nIGx1w7RuIGLhuq10Ljwvc21hbGw+PC9kZXRhaWxzPjwvZGl2PjwvZGl2PjwvZGl2PjxkaXYgY2xhc3M9ImNhcmQiPjxoMj48c3BhbiBjbGFzcz0ic3RlcCI+Mzwvc3Bhbj5VcGxvYWQgJmFtcDsgxJHhu5VpIGF2YXRhcjwvaDI+PGJ1dHRvbiBpZD0iYnRuVXBsb2FkIiBjbGFzcz0icHJpbWFyeSI+VXBsb2FkIGF2YXRhciBsw6puIEdhcmVuYTwvYnV0dG9uPjxzcGFuIGlkPSJ1cGxvYWRTdGF0ZSIgYXJpYS1saXZlPSJwb2xpdGUiPjwvc3Bhbj48L2Rpdj48ZGl2IGNsYXNzPSJjYXJkIj48aDI+PHNwYW4gY2xhc3M9InN0ZXAiPjQ8L3NwYW4+Tmjhuq10IGvDvTwvaDI+PGJ1dHRvbiBpZD0iYnRuRXhwb3J0TG9nIj5YdeG6pXQgbmjhuq10IGvDvTwvYnV0dG9uPjwvZGl2PjxuYXYgY2xhc3M9InN1cHBvcnQiIGFyaWEtbGFiZWw9Ikjhu5cgdHLhu6MiPjxhIGNsYXNzPSJ0ZyIgaHJlZj0iaHR0cHM6Ly90Lm1lL3V3YWxpZSIgdGFyZ2V0PSJfYmxhbmsiIHJlbD0ibm9vcGVuZXIgbm9yZWZlcnJlciIgYXJpYS1sYWJlbD0iSOG7lyB0cuG7oyBxdWEgVGVsZWdyYW0iPjxzdmcgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJjdXJyZW50Q29sb3IiIGFyaWEtaGlkZGVuPSJ0cnVlIj48cGF0aCBkPSJNMjEuOSA0LjQgMTkgMTkuMWMtLjIgMS0uOCAxLjItMS42LjhsLTQuNS0zLjMtMi4yIDIuMWMtLjIuMi0uNC40LS45LjRsLjMtNC42TDE4LjUgN2MuNC0uMy0uMS0uNS0uNi0uMkw3LjYgMTMuMiAzLjIgMTEuOGMtMS0uMy0xLTEgLjItMS40bDE3LjMtNi43Yy44LS4zIDEuNS4yIDEuMi43WiIvPjwvc3ZnPjxzcGFuPlRlbGVncmFtPC9zcGFuPjwvYT48YSBjbGFzcz0iaWciIGhyZWY9Imh0dHBzOi8vaW5zdGFncmFtLmNvbS91dXdzYV9fIiB0YXJnZXQ9Il9ibGFuayIgcmVsPSJub29wZW5lciBub3JlZmVycmVyIiBhcmlhLWxhYmVsPSJI4buXIHRy4bujIHF1YSBJbnN0YWdyYW0iPjxzdmcgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9ImN1cnJlbnRDb2xvciIgc3Ryb2tlLXdpZHRoPSIyIiBhcmlhLWhpZGRlbj0idHJ1ZSI+PHJlY3QgeD0iMyIgeT0iMyIgd2lkdGg9IjE4IiBoZWlnaHQ9IjE4IiByeD0iNSIvPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTIiIHI9IjQiLz48Y2lyY2xlIGN4PSIxNy4yIiBjeT0iNi44IiByPSIxIiBmaWxsPSJjdXJyZW50Q29sb3IiIHN0cm9rZT0ibm9uZSIvPjwvc3ZnPjxzcGFuPkluc3RhZ3JhbTwvc3Bhbj48L2E+PC9uYXY+PC9kaXY+PGRpdiBpZD0ibG9nVmlldyIgc3R5bGU9ImRpc3BsYXk6bm9uZSI+PGgxPk5o4bqtdCBrw70gY2jhuqluIMSRb8OhbjwvaDE+PGRpdiBjbGFzcz0iY2FyZCI+PGRpdiBjbGFzcz0ibG9nQWN0aW9ucyI+PGJ1dHRvbiBpZD0iYnRuTG9nQmFjayI+4oaQIFF1YXkgbOG6oWk8L2J1dHRvbj48YnV0dG9uIGlkPSJidG5Mb2dEb3dubG9hZCIgY2xhc3M9InByaW1hcnkiPlThuqNpIC50eHQ8L2J1dHRvbj48YnV0dG9uIGlkPSJidG5Mb2dDb3B5Ij5TYW8gY2jDqXA8L2J1dHRvbj48c3BhbiBpZD0ibG9nU3RhdGUiPjwvc3Bhbj48L2Rpdj48cHJlIGlkPSJsb2dQcmUiPjwvcHJlPjwvZGl2PjwvZGl2PiA8c2NyaXB0PmNvbnN0IF9hPWlkPT5kb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCk7bGV0IF9iPW51bGwsX2M9MSxfZD0xLF9lPTAsX2Y9MCxfZz0iIjtjb25zdCBfaD1fYSgiY3JvcCIpLF9pPV9oLmdldENvbnRleHQoIjJkIik7Y29uc3QgX2o9IiI7Y29uc3QgX2s9KGxvY2FsU3RvcmFnZS5nZXRJdGVtKCJhcGlCYXNlIik/P19qKS5yZXBsYWNlKC9cLyQvLCIiKTtjb25zdCBfbD0iX19UVVJOU1RJTEVfU0lURUtFWV9fIjtsZXQgX209IiIsX249bnVsbDtmdW5jdGlvbiBfbygpe19tPSIiO2lmKF9uIT09bnVsbCYmd2luZG93LnR1cm5zdGlsZSl0cnl7d2luZG93LnR1cm5zdGlsZS5yZXNldChfbik7fWNhdGNoe319ZnVuY3Rpb24gX3AoKXtpZighX2wpcmV0dXJuO19hKCJ0dXJuc3RpbGVCb3giKS5zdHlsZS5kaXNwbGF5PSJibG9jayI7d2luZG93Lm9uVHVybnN0aWxlTG9hZD0oKT0+e19uPXdpbmRvdy50dXJuc3RpbGUucmVuZGVyKCIjdHVybnN0aWxlV2lkZ2V0Iix7dGhlbWU6ZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50LmRhdGFzZXQudGhlbWU9PT0iZGFyayI/ImRhcmsiOiJsaWdodCIsc2l0ZWtleTpfbCxjYWxsYmFjazooX2FtKT0+e19tPV9hbTt9LCJleHBpcmVkLWNhbGxiYWNrIjooKT0+e19tPSIiO30sImVycm9yLWNhbGxiYWNrIjooKT0+e19tPSIiO30sfSk7fTtjb25zdCBfYWQ9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgic2NyaXB0Iik7X2FkLnNyYz0iaHR0cHM6Ly9jaGFsbGVuZ2VzLmNsb3VkZmxhcmUuY29tL3R1cm5zdGlsZS92MC9hcGkuanM/cmVuZGVyPWV4cGxpY2l0Jm9ubG9hZD1vblR1cm5zdGlsZUxvYWQiO19hZC5hc3luYz10cnVlO19hZC5kZWZlcj10cnVlO2RvY3VtZW50LmhlYWQuYXBwZW5kQ2hpbGQoX2FkKTt9Y29uc3QgX3E9W107Y29uc3QgX3I9bj0+U3RyaW5nKG4pLnBhZFN0YXJ0KDIsIjAiKTtmdW5jdGlvbiBfcyhkKXtyZXR1cm4gYCR7X3IoZC5nZXRIb3VycygpKX06JHtfcihkLmdldE1pbnV0ZXMoKSl9OiR7X3IoZC5nZXRTZWNvbmRzKCkpfS5gK1N0cmluZyhkLmdldE1pbGxpc2Vjb25kcygpKS5wYWRTdGFydCgzLCIwIik7fWZ1bmN0aW9uIF90KF9hbil7aWYoL1xiTOG7lklcYnxs4buXaS9pLnRlc3QoX2FuKSlyZXR1cm4gIkzhu5ZJIjtpZigvY+G6o25oIGLDoW8vaS50ZXN0KF9hbikpcmV0dXJuICJD4bqiTkggQsOBTyI7aWYoL1xiT0tcYnx0aMOgbmggY8O0bmd8aG/DoG4gdOG6pXQvaS50ZXN0KF9hbikpcmV0dXJuICJPSyI7cmV0dXJuICJJTkZPIjt9ZnVuY3Rpb24gX3UoX2FuLF9hbyl7Y29uc3QgX2FoPVN0cmluZyhfYW4pO19xLnB1c2goe3Q6RGF0ZS5ub3coKSxsZXZlbDpfYW98fF90KF9haCksbXNnOl9haH0pO31mdW5jdGlvbiBfdihfYXApe19xLnB1c2goe3Q6RGF0ZS5ub3coKSxzZWN0aW9uOl9hcH0pO31mdW5jdGlvbiBfdyhfYXEpe2lmKCFfYXF8fCFfYXEubGVuZ3RoKXJldHVybjtmb3IoY29uc3QgZSBvZiBfYXEpe2lmKGUmJnR5cGVvZiBlPT09Im9iamVjdCImJiJtc2ciIGluIGUpe19xLnB1c2goe3Q6dHlwZW9mIGUudD09PSJudW1iZXIiP2UudDpEYXRlLm5vdygpLGxldmVsOmUubGV2ZWx8fF90KGUubXNnKSxtc2c6U3RyaW5nKGUubXNnKX0pO31lbHNle2NvbnN0IF9haD1TdHJpbmcoZSkucmVwbGFjZSgvXlxbXGR7Mn06XGR7Mn06XGR7Mn1cLlxkezN9IFVUQ1xdIC8sIiIpO19xLnB1c2goe3Q6RGF0ZS5ub3coKSxsZXZlbDpfdChfYWgpLG1zZzpfYWh9KTt9fX1mdW5jdGlvbiBfeCgpe2NvbnN0IF9XPVtdO2NvbnN0IF9hZT1bXTtsZXQgX2FrPW51bGw7Zm9yKGNvbnN0IGUgb2YgX3Epe2lmKGUuc2VjdGlvbil7X2FrPXtzZWN0aW9uOmUsZW50cmllczpbXX07X2FlLnB1c2goX2FrKTt9ZWxzZSBpZighX2FrKXtfVy5wdXNoKGUpO31lbHNle19hay5lbnRyaWVzLnB1c2goZSk7fX1jb25zdCBfYWI9Wy4uLl9XXTtmb3IoY29uc3QgaXRlbSBvZiBfYWUpe2NvbnN0IHNlY3Rpb249aXRlbS5zZWN0aW9uLF9hcT1pdGVtLmVudHJpZXM7X2FiLnB1c2goc2VjdGlvbik7X2FxLm1hcCgoZSxpKT0+W2UsaV0pLnNvcnQoKGEsYik9PihhWzBdLnQtYlswXS50KXx8KGFbMV0tYlsxXSkpLmZvckVhY2goKFtlXSk9Pl9hYi5wdXNoKGUpKTt9cmV0dXJuIF9hYjt9ZnVuY3Rpb24gX3koKXtjb25zdCBfYWI9W107Zm9yKGNvbnN0IGUgb2YgX3goKSl7aWYoZS5zZWN0aW9uKXtpZihfYWIubGVuZ3RoKV9hYi5wdXNoKCIiKTtfYWIucHVzaChgPT09ICR7ZS5zZWN0aW9ufSDigJQgJHtfcyhuZXcgRGF0ZShlLnQpKS5zbGljZSgwLDgpfSA9PT1gKTt9ZWxzZXtjb25zdCBfWT1lLm1zZy5zcGxpdCgiXG4iKTtfYWIucHVzaChgWyR7X3MobmV3IERhdGUoZS50KSl9XSBbJHtlLmxldmVsfV0gJHtfWVswXX1gKTtmb3IoY29uc3QgX1Mgb2YgX1kuc2xpY2UoMSkpX2FiLnB1c2goYCAgICAke19TfWApO319cmV0dXJuIF9hYjt9ZnVuY3Rpb24gX3ooKXtjb25zdCBfUj1feSgpO3JldHVybiBfUi5sZW5ndGg/X1Iuam9pbigiXG4iKSsiXG4iOiJDaMawYSBjw7MgdGhhbyB0w6FjIG7DoG8uXG4iO31mdW5jdGlvbiBfQShzKXtyZXR1cm4gcy5yZXBsYWNlKC8mL2csIiZhbXA7IikucmVwbGFjZSgvPC9nLCImbHQ7IikucmVwbGFjZSgvPi9nLCImZ3Q7IikucmVwbGFjZSgvIi9nLCImcXVvdDsiKS5yZXBsYWNlKC8nL2csIiYjMzk7Iik7fWZ1bmN0aW9uIF9CKCl7Y29uc3QgZD1uZXcgRGF0ZSgpO3JldHVybiBgZ2FyZW5hLWF2YXRhci1sb2ctJHtkLmdldEZ1bGxZZWFyKCl9JHtfcihkLmdldE1vbnRoKCkrMSl9JHtfcihkLmdldERhdGUoKSl9YCtgLSR7X3IoZC5nZXRIb3VycygpKX0ke19yKGQuZ2V0TWludXRlcygpKX0ke19yKGQuZ2V0U2Vjb25kcygpKX0udHh0YDt9ZnVuY3Rpb24gX0MoX2FoKXtjb25zdCBfYWo9VVJMLmNyZWF0ZU9iamVjdFVSTChuZXcgQmxvYihbX2FoXSx7dHlwZToidGV4dC9wbGFpbjtjaGFyc2V0PXV0Zi04In0pKTtjb25zdCBhPWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoImEiKTthLmhyZWY9X2FqO2EuZG93bmxvYWQ9X0IoKTthLmNsaWNrKCk7c2V0VGltZW91dCgoKT0+VVJMLnJldm9rZU9iamVjdFVSTChfYWopLDUwMDApO31sZXQgX0Q9IiI7ZnVuY3Rpb24gX0UoKXtfRD1feigpO19hKCJsb2dQcmUiKS5pbm5lckhUTUw9X0EoX0QpO31fYSgiYnRuRXhwb3J0TG9nIikub25jbGljaz0oKT0+e19FKCk7X2EoImxvZ1N0YXRlIikudGV4dENvbnRlbnQ9IiI7X2EoIm1haW5WaWV3Iikuc3R5bGUuZGlzcGxheT0ibm9uZSI7X2EoImxvZ1ZpZXciKS5zdHlsZS5kaXNwbGF5PSJibG9jayI7d2luZG93LnNjcm9sbFRvKDAsMCk7fTtfYSgiYnRuTG9nQmFjayIpLm9uY2xpY2s9KCk9PntfYSgibG9nVmlldyIpLnN0eWxlLmRpc3BsYXk9Im5vbmUiO19hKCJtYWluVmlldyIpLnN0eWxlLmRpc3BsYXk9ImJsb2NrIjt3aW5kb3cuc2Nyb2xsVG8oMCwwKTt9O19hKCJidG5Mb2dEb3dubG9hZCIpLm9uY2xpY2s9KCk9PntfQyhfRCk7X2EoImxvZ1N0YXRlIikuaW5uZXJIVE1MPWA8c3BhbiBjbGFzcz0ib2siPsSQw6MgdOG6o2kgJHtfQigpfTwvc3Bhbj5gO307X2EoImJ0bkxvZ0NvcHkiKS5vbmNsaWNrPWFzeW5jKCk9Pnt0cnl7YXdhaXQgbmF2aWdhdG9yLmNsaXBib2FyZC53cml0ZVRleHQoX0QpO31jYXRjaChlKXtjb25zdCBfYWc9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgidGV4dGFyZWEiKTtfYWcudmFsdWU9X0Q7ZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChfYWcpO19hZy5zZWxlY3QoKTtkb2N1bWVudC5leGVjQ29tbWFuZCgiY29weSIpO19hZy5yZW1vdmUoKTt9X2EoImxvZ1N0YXRlIikuaW5uZXJIVE1MPWA8c3BhbiBjbGFzcz0ib2siPsSQw6Mgc2FvIGNow6lwIG5o4bqtdCBrw708L3NwYW4+YDt9O2Z1bmN0aW9uIF9GKCl7X2kuZmlsbFN0eWxlPSIjZThlZWY3IjtfaS5maWxsUmVjdCgwLDAsNzIwLDcyMCk7aWYoIV9iKXtfaS5maWxsU3R5bGU9IiM3YzhkYWIiO19pLmZvbnQ9IjYwMCAyOHB4IHNhbnMtc2VyaWYiO19pLmZpbGxUZXh0KCJDaOG7jW4g4bqjbmgg4bufIHRyw6puIiwyMzAsMzY1KTtyZXR1cm47fWNvbnN0IHc9X2IubmF0dXJhbFdpZHRoKl9kKl9jLGg9X2IubmF0dXJhbEhlaWdodCpfZCpfYztfZT1NYXRoLm1pbigwLE1hdGgubWF4KDcyMC13LF9lKSk7X2Y9TWF0aC5taW4oMCxNYXRoLm1heCg3MjAtaCxfZikpO19pLmRyYXdJbWFnZShfYixfZSxfZix3LGgpO19MKCk7fV9hKCJmaWxlIikuYWRkRXZlbnRMaXN0ZW5lcigiY2hhbmdlIixlPT57Y29uc3QgZj1lLnRhcmdldC5maWxlc1swXTtpZighZilyZXR1cm47X3YoIkNo4buNbiDhuqNuaCIpO2NvbnN0IF9haj1VUkwuY3JlYXRlT2JqZWN0VVJMKGYpO19iPW5ldyBJbWFnZSgpO191KGBDaOG7jW4g4bqjbmg6ICR7Zi5uYW1lfSwgJHtmLnNpemV9IGJ5dGUsIMSR4buLbmggZOG6oW5nICR7Zi50eXBlfHwia2jDtG5nIHjDoWMgxJHhu4tuaCJ9YCk7X2Iub25sb2FkPSgpPT57X3UoYOG6om5oIGfhu5FjOiAke19iLm5hdHVyYWxXaWR0aH3DlyR7X2IubmF0dXJhbEhlaWdodH1weCwgJHtmLnNpemV9IGJ5dGUsIGArYMSR4buLbmggZOG6oW5nICR7Zi50eXBlfHwia2jDtG5nIHjDoWMgxJHhu4tuaCJ9YCwiT0siKTtfZD1NYXRoLm1heCg3MjAvX2IubmF0dXJhbFdpZHRoLDcyMC9fYi5uYXR1cmFsSGVpZ2h0KTtfYz0xO19hKCJ6b29tIikudmFsdWU9MTtfZT0oNzIwLV9iLm5hdHVyYWxXaWR0aCpfZCkvMjtfZj0oNzIwLV9iLm5hdHVyYWxIZWlnaHQqX2QpLzI7X0YoKTt9O19iLm9uZXJyb3I9KCk9Pl91KGDhuqJuaCBn4buRYzogdHLDrG5oIGR1eeG7h3Qga2jDtG5nIMSR4buNYyDEkcaw4bujYyBmaWxlICR7Zi5uYW1lfSAoJHtmLnNpemV9IGJ5dGUsIGArYMSR4buLbmggZOG6oW5nICR7Zi50eXBlfHwia2jDtG5nIHjDoWMgxJHhu4tuaCJ9KWAsIkzhu5ZJIik7X2Iuc3JjPV9hajt9KTtsZXQgX0c9bnVsbDtfaC5hZGRFdmVudExpc3RlbmVyKCJwb2ludGVyZG93biIsZT0+e19HPVtlLmNsaWVudFgsZS5jbGllbnRZLF9lLF9mXTtfaC5zZXRQb2ludGVyQ2FwdHVyZShlLnBvaW50ZXJJZCk7fSk7X2guYWRkRXZlbnRMaXN0ZW5lcigicG9pbnRlcm1vdmUiLGU9PntpZighX0cpcmV0dXJuO2NvbnN0IHI9X2guZ2V0Qm91bmRpbmdDbGllbnRSZWN0KCksaz03MjAvci53aWR0aDtfZT1fR1syXSsoZS5jbGllbnRYLV9HWzBdKSprO19mPV9HWzNdKyhlLmNsaWVudFktX0dbMV0pKms7X0YoKTt9KTtfaC5hZGRFdmVudExpc3RlbmVyKCJwb2ludGVydXAiLCgpPT5fRz1udWxsKTtmdW5jdGlvbiBfSCh6KXtpZighX2IpcmV0dXJuO2NvbnN0IF9UPSgzNjAtX2UpL19jLF9VPSgzNjAtX2YpL19jO19jPU1hdGgubWluKDQsTWF0aC5tYXgoMSx6KSk7X2EoInpvb20iKS52YWx1ZT1fYztfZT0zNjAtX1QqX2M7X2Y9MzYwLV9VKl9jO19GKCk7fV9hKCJ6b29tIikuYWRkRXZlbnRMaXN0ZW5lcigiaW5wdXQiLGU9Pl9IKHBhcnNlRmxvYXQoZS50YXJnZXQudmFsdWUpKSk7X2guYWRkRXZlbnRMaXN0ZW5lcigid2hlZWwiLGU9PntlLnByZXZlbnREZWZhdWx0KCk7X0goX2MqKGUuZGVsdGFZPDA/MS4wODowLjkzKSk7fSx7cGFzc2l2ZTpmYWxzZX0pO2Z1bmN0aW9uIF9heihfYVcpe2NvbnN0IGM9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgiY2FudmFzIik7Yy53aWR0aD1jLmhlaWdodD1fYVc7Y29uc3QgZz1jLmdldENvbnRleHQoIjJkIik7Zy5pbWFnZVNtb290aGluZ0VuYWJsZWQ9dHJ1ZTtnLmltYWdlU21vb3RoaW5nUXVhbGl0eT0iaGlnaCI7cmV0dXJuIGM7fWZ1bmN0aW9uIF9hQShfYXcpe2NvbnN0IHM9X2QqX2M7Y29uc3QgX2FUPS1fZS9zLF9hVT0tX2YvcyxfYVY9NzIwL3M7Y29uc3QgX2FEPV9hdy9fYVY7Y29uc3QgX2FiPV9heihfYXcpO2lmKF9hVj5fYXcqMS42KXtsZXQgX2FQPU1hdGgubWluKDIwNDgsTWF0aC5tYXgoX2F3KjIsTWF0aC5yb3VuZChfYVYvMikpKTtsZXQgX2FRPV9heihfYVApO19hUS5nZXRDb250ZXh0KCIyZCIpLmRyYXdJbWFnZShfYixfYVQsX2FVLF9hVixfYVYsMCwwLF9hUCxfYVApO3doaWxlKF9hUS53aWR0aC8yPj1fYXcpe2NvbnN0IF9hUz1NYXRoLnJvdW5kKF9hUS53aWR0aC8yKTtjb25zdCBfYVI9X2F6KF9hUyk7X2FSLmdldENvbnRleHQoIjJkIikuZHJhd0ltYWdlKF9hUSwwLDAsX2FTLF9hUyk7X2FRPV9hUjt9X2FiLmdldENvbnRleHQoIjJkIikuZHJhd0ltYWdlKF9hUSwwLDAsX2F3LF9hdyk7fWVsc2V7X2FiLmdldENvbnRleHQoIjJkIikuZHJhd0ltYWdlKF9iLF9hVCxfYVUsX2FWLF9hViwwLDAsX2F3LF9hdyk7fXJldHVybntjYW52YXM6X2FiLHJhdGlvOl9hRH07fWZ1bmN0aW9uIF9hQihfYUQsX2FFKXtsZXQgX2FGPV9hRD49MT8wLjU1K01hdGgubWluKDAuNjUsKF9hRC0xKSowLjQ1KTowLjMwKzAuMjUqX2FEO2lmKF9hRSlfYUYqPTAuNztyZXR1cm4gX2FGO31mdW5jdGlvbiBfYUMoX2FKLF9hRixfYUcpe2NvbnN0IHc9X2FKLndpZHRoLGg9X2FKLmhlaWdodDtjb25zdCBfYUs9X2FKLmRhdGE7Y29uc3QgX2FMPW5ldyBVaW50OENsYW1wZWRBcnJheShfYUsubGVuZ3RoKTtjb25zdCBfYU09bmV3IFVpbnQ4Q2xhbXBlZEFycmF5KF9hSy5sZW5ndGgpO2ZvcihsZXQgeT0wO3k8aDt5Kyspe2NvbnN0IHJvdz15Knc7Zm9yKGxldCB4PTA7eDx3O3grKyl7Y29uc3QgaT0ocm93K3gpKjQ7Y29uc3QgbD0ocm93K01hdGgubWF4KDAseC0xKSkqNDtjb25zdCByPShyb3crTWF0aC5taW4ody0xLHgrMSkpKjQ7Zm9yKGxldCBfYmE9MDtfYmE8MztfYmErKylfYUxbaStfYmFdPShfYUtbbCtfYmFdKzIqX2FLW2krX2JhXStfYUtbcitfYmFdKS80O19hTFtpKzNdPV9hS1tpKzNdO319Zm9yKGxldCB5PTA7eTxoO3krKyl7Y29uc3QgdXA9TWF0aC5tYXgoMCx5LTEpKncscm93PXkqdyxkb3duPU1hdGgubWluKGgtMSx5KzEpKnc7Zm9yKGxldCB4PTA7eDx3O3grKyl7Y29uc3QgaT0ocm93K3gpKjQsdT0odXAreCkqNCxkPShkb3duK3gpKjQ7Zm9yKGxldCBfYmE9MDtfYmE8MztfYmErKylfYU1baStfYmFdPShfYUxbdStfYmFdKzIqX2FMW2krX2JhXStfYUxbZCtfYmFdKS80O19hTVtpKzNdPV9hS1tpKzNdO319bGV0IF9hTj0wLF9hWD0wO2ZvcihsZXQgaT0wO2k8X2FLLmxlbmd0aDtpKz02NCl7X2FOKz0oTWF0aC5hYnMoX2FLW2ldLV9hTVtpXSkrTWF0aC5hYnMoX2FLW2krMV0tX2FNW2krMV0pK01hdGguYWJzKF9hS1tpKzJdLV9hTVtpKzJdKSkvMztfYVgrKzt9X2FOPV9hWD9fYU4vX2FYOjA7bGV0IF9hTz1fYU48PTU/MS4xNTpfYU4+PTIwPzAuNjU6MS4xNS0oX2FOLTUpKigwLjUvMTUpO2NvbnN0IF9hSD1NYXRoLm1pbigxLjI1LF9hRipfYU8pO2ZvcihsZXQgaT0wO2k8X2FLLmxlbmd0aDtpKz00KXtmb3IobGV0IF9iYT0wO19iYTwzO19iYSsrKXtjb25zdCBfYVk9X2FLW2krX2JhXS1fYU1baStfYmFdO2NvbnN0IF9hWj1NYXRoLmFicyhfYVkpO2lmKF9hWj5fYUcpX2FLW2krX2JhXT1fYUtbaStfYmFdK19hSCooX2FZLU1hdGguc2lnbihfYVkpKl9hRyk7fX1yZXR1cm4gX2FIO31mdW5jdGlvbiBfSShfYXcsX2F4LF9hRSl7cmV0dXJuIG5ldyBQcm9taXNlKHJlc29sdmU9Pntjb25zdCBfYUk9X2FBKF9hdyk7Y29uc3QgYz1fYUkuY2FudmFzO2NvbnN0IGc9Yy5nZXRDb250ZXh0KCIyZCIpO2NvbnN0IF9hRz0oX2FJLnJhdGlvPj0xPzI6MykrKF9hRT8xOjApO2xldCBfYUg9MDt0cnl7Y29uc3QgX2FKPWcuZ2V0SW1hZ2VEYXRhKDAsMCxfYXcsX2F3KTtfYUg9X2FDKF9hSixfYUIoX2FJLnJhdGlvLF9hRSksX2FHKTtnLnB1dEltYWdlRGF0YShfYUosMCwwKTt9Y2F0Y2goZSl7X2FIPTA7fWMudG9CbG9iKGI9PmIuYXJyYXlCdWZmZXIoKS50aGVuKGJ1Zj0+cmVzb2x2ZSh7Ynl0ZXM6bmV3IFVpbnQ4QXJyYXkoYnVmKSxyYXRpbzpfYUkucmF0aW8sYW1vdW50Ol9hSCx0aHJlc2hvbGQ6X2FHLH0pKSwiaW1hZ2UvanBlZyIsX2F4LzEwMCk7fSk7fWNvbnN0IF9KPWJ5dGVzPT57bGV0IHM9IiI7Ynl0ZXMuZm9yRWFjaChiPT5zKz1TdHJpbmcuZnJvbUNoYXJDb2RlKGIpKTtyZXR1cm4gYnRvYShzKTt9O2xldCBfSz1udWxsO2Z1bmN0aW9uIF9MKCl7aWYoIV9iKXJldHVybjtjbGVhclRpbWVvdXQoX0spO19LPXNldFRpbWVvdXQoYXN5bmMoKT0+e2NvbnN0IF9aPWF3YWl0IF9JKCtfYSgibWFpblNpemUiKS52YWx1ZSwrX2EoIm1haW5RIikudmFsdWUsZmFsc2UpO2NvbnN0IF9haT1hd2FpdCBfSSgrX2EoInRuU2l6ZSIpLnZhbHVlLCtfYSgidG5RIikudmFsdWUsdHJ1ZSk7X2EoInNpemVzIikuaW5uZXJIVE1MPWDhuqJuaCBjaMOtbmg6IDxiPiR7KF9aLmJ5dGVzLmxlbmd0aC8xMDI0KS50b0ZpeGVkKDApfSBLQjwvYj4gwrcgYCtgVGh1bWJuYWlsOiA8Yj4keyhfYWkuYnl0ZXMubGVuZ3RoLzEwMjQpLnRvRml4ZWQoMCl9IEtCPC9iPmA7fSwyNTApO31bIm1haW5TaXplIiwibWFpblEiLCJ0blNpemUiLCJ0blEiXS5mb3JFYWNoKGlkPT5fYShpZCkuYWRkRXZlbnRMaXN0ZW5lcigiY2hhbmdlIixfTCkpO19GKCk7X2EoImJ0blRvZ2dsZVBhc3N3b3JkIikub25jbGljaz0oKT0+e2NvbnN0IF9YPV9hKCJwYXNzd29yZCIpLF9heT1fWC50eXBlPT09InBhc3N3b3JkIjtfWC50eXBlPV9heT8idGV4dCI6InBhc3N3b3JkIjtfYSgiYnRuVG9nZ2xlUGFzc3dvcmQiKS50ZXh0Q29udGVudD1fYXk/IuG6qG4iOiJIaeG7h24iO19hKCJidG5Ub2dnbGVQYXNzd29yZCIpLnNldEF0dHJpYnV0ZSgiYXJpYS1sYWJlbCIsX2F5PyLhuqhuIG3huq10IGto4bqpdSI6Ikhp4buHbiBt4bqtdCBraOG6qXUiKTtfYSgiYnRuVG9nZ2xlUGFzc3dvcmQiKS5zZXRBdHRyaWJ1dGUoImFyaWEtcHJlc3NlZCIsU3RyaW5nKF9heSkpO19YLmZvY3VzKCk7fTtmdW5jdGlvbiBfTShfYXIsX2FzLF9hdCl7aWYoX2FzKXtfYXIuZGF0YXNldC5sYWJlbD1fYXIudGV4dENvbnRlbnQ7X2FyLnRleHRDb250ZW50PV9hdDtfYXIuZGlzYWJsZWQ9dHJ1ZTtfYXIuY2xhc3NMaXN0LmFkZCgiYnVzeSIpO31lbHNle2lmKF9hci5kYXRhc2V0LmxhYmVsKV9hci50ZXh0Q29udGVudD1fYXIuZGF0YXNldC5sYWJlbDtfYXIuZGlzYWJsZWQ9ZmFsc2U7X2FyLmNsYXNzTGlzdC5yZW1vdmUoImJ1c3kiKTt9fWxldCBfYmU9bnVsbDtmdW5jdGlvbiBfTigpe3JldHVybnthY2NvdW50Ol9iZT9fYmUuYWNjb3VudDpfYSgiYWNjb3VudCIpLnZhbHVlLHBhc3N3b3JkOl9iZT9fYmUucGFzc3dvcmQ6X2EoInBhc3N3b3JkIikudmFsdWUsYWNjb3VudF90eXBlOiJhdXRvIixjYXB0Y2hhX2tleTpfZyxjYXB0Y2hhOl9hKCJjYXB0Y2hhIikudmFsdWUsdHVybnN0aWxlX3Rva2VuOl9tfTt9YXN5bmMgZnVuY3Rpb24gX08oX2F1LF9SKXtjb25zdCBfYWY9cGVyZm9ybWFuY2Uubm93KCk7Y29uc3QgX2FhPSgpPT5NYXRoLnJvdW5kKHBlcmZvcm1hbmNlLm5vdygpLV9hZik7bGV0IHI7dHJ5e3I9YXdhaXQgZmV0Y2goX2srX2F1LHttZXRob2Q6IlBPU1QiLGhlYWRlcnM6eyJDb250ZW50LVR5cGUiOiJhcHBsaWNhdGlvbi9qc29uIn0sYm9keTpKU09OLnN0cmluZ2lmeShfUil9KTt9Y2F0Y2goZSl7X3UoYFBPU1QgJHtfYXV9IHRo4bqldCBi4bqhaTogJHtlJiZlLm1lc3NhZ2V8fGV9ICgke19hYSgpfW1zKWAsIkzhu5ZJIik7ZS5fbG9nZ2VkPXRydWU7dGhyb3cgZTt9Y29uc3QgX2FoPWF3YWl0IHIudGV4dCgpO2xldCBfYWw7dHJ5e19hbD1KU09OLnBhcnNlKF9haCk7fWNhdGNoKGUpe191KGBQT1NUICR7X2F1fSB0aOG6pXQgYuG6oWk6IEhUVFAgJHtyLnN0YXR1c30sIHBo4bqjbiBo4buTaSBraMO0bmcgcGjhuqNpIEpTT04gKCR7X2FhKCl9bXMpYCwiTOG7lkkiKTtjb25zdCBfVj1uZXcgRXJyb3IoYEhUVFAgJHtyLnN0YXR1c30sIHBo4bqjbiBo4buTaSBraMO0bmcgcGjhuqNpIEpTT046ICR7X2FoLnNsaWNlKDAsMjAwKX1gKTtfVi5fbG9nZ2VkPXRydWU7dGhyb3cgX1Y7fV93KF9hbC5sb2cpO2lmKCFfYWwub2smJiEoX2FsLmxvZyYmX2FsLmxvZy5sZW5ndGgpKV91KGBQT1NUICR7X2F1fSB0aOG6pXQgYuG6oWk6IEhUVFAgJHtyLnN0YXR1c31gKyhfYWwucmVzdWx0IT1udWxsP2AsIHJlc3VsdD0ke19hbC5yZXN1bHR9YDoiIikrKF9hbC5lcnJvcj9gLCAke19hbC5lcnJvcn1gOiIiKStgICgke19hYSgpfW1zKWAsKHIuc3RhdHVzPT09NDI5fHxyLnN0YXR1cz09PTQwMyk/IkPhuqJOSCBCw4FPIjoiTOG7lkkiKTtpZihfYXU9PT0iL2FwaS9sb2dpbiJ8fF9hdT09PSIvYXBpL3VwbG9hZCIpX28oKTtyZXR1cm4gX2FsO31mdW5jdGlvbiBfUChfYWMpe2lmKF9hYy5uZWVkX2NhcHRjaGEpe19nPV9hYy5jYXB0Y2hhX2tleTtfYSgiY2FwdGNoYUltZyIpLnNyYz1fYWMuY2FwdGNoYV91cmwrIiZ0PSIrRGF0ZS5ub3coKTtfYSgiY2FwdGNoYUJveCIpLnN0eWxlLmRpc3BsYXk9ImJsb2NrIjtfYSgiY2FwdGNoYSIpLnZhbHVlPSIiO19hKCJjYXB0Y2hhIikuZm9jdXMoKTt9fWZ1bmN0aW9uIF9RKF9hdil7X2EoImJ0bkxvZ291dCIpLnN0eWxlLmRpc3BsYXk9X2F2PyIiOiJub25lIjtpZihfYXYpe2lmKF9hKCJhY2NvdW50IikudmFsdWUmJl9hKCJwYXNzd29yZCIpLnZhbHVlKV9iZT17YWNjb3VudDpfYSgiYWNjb3VudCIpLnZhbHVlLHBhc3N3b3JkOl9hKCJwYXNzd29yZCIpLnZhbHVlfTtfYSgiYWNjb3VudCIpLnZhbHVlPSIiO19hKCJwYXNzd29yZCIpLnZhbHVlPSIiO19hKCJjYXB0Y2hhIikudmFsdWU9IiI7X2EoInBhc3N3b3JkIikudHlwZT0icGFzc3dvcmQiO19hKCJidG5Ub2dnbGVQYXNzd29yZCIpLnRleHRDb250ZW50PSJIaeG7h24iO19hKCJidG5Ub2dnbGVQYXNzd29yZCIpLnNldEF0dHJpYnV0ZSgiYXJpYS1sYWJlbCIsIkhp4buHbiBt4bqtdCBraOG6qXUiKTtfYSgiYnRuVG9nZ2xlUGFzc3dvcmQiKS5zZXRBdHRyaWJ1dGUoImFyaWEtcHJlc3NlZCIsImZhbHNlIik7X2c9IiI7X2EoImxvZ2luRm9ybSIpLnN0eWxlLmRpc3BsYXk9Im5vbmUiO19hKCJjYXB0Y2hhQm94Iikuc3R5bGUuZGlzcGxheT0ibm9uZSI7X2EoInR1cm5zdGlsZUJveCIpLnN0eWxlLmRpc3BsYXk9Im5vbmUiO19hKCJsb2dpblN0YXRlIikuaW5uZXJIVE1MPWA8c3BhbiBjbGFzcz0ib2siPsSQxINuZyBuaOG6rXAgdGjDoG5oIGPDtG5nPC9zcGFuPmA7fWVsc2V7X2JlPW51bGw7X2c9IiI7X2EoImFjY291bnQiKS52YWx1ZT0iIjtfYSgicGFzc3dvcmQiKS52YWx1ZT0iIjtfYSgiY2FwdGNoYSIpLnZhbHVlPSIiO19hKCJsb2dpbkZvcm0iKS5zdHlsZS5kaXNwbGF5PSIiO19hKCJjYXB0Y2hhQm94Iikuc3R5bGUuZGlzcGxheT0ibm9uZSI7X2EoInR1cm5zdGlsZUJveCIpLnN0eWxlLmRpc3BsYXk9X2w/ImJsb2NrIjoibm9uZSI7X28oKTtfYSgibG9naW5TdGF0ZSIpLnRleHRDb250ZW50PSIiO319X2EoImJ0bkxvZ2luIikub25jbGljaz1hc3luYygpPT57X3YoIsSQxINuZyBuaOG6rXAiKTtfTShfYSgiYnRuTG9naW4iKSx0cnVlLCLEkGFuZyDEkcSDbmcgbmjhuq1wLi4uIik7X2EoImxvZ2luU3RhdGUiKS50ZXh0Q29udGVudD0ixJBhbmcgxJHEg25nIG5o4bqtcC4uLiI7dHJ5e2NvbnN0IF9hYz1hd2FpdCBfTygiL2FwaS9sb2dpbiIsX04oKSk7X1AoX2FjKTtfYSgibG9naW5TdGF0ZSIpLmlubmVySFRNTD1fYWMub2s/YDxzcGFuIGNsYXNzPSJvayI+xJDEg25nIG5o4bqtcCB0aMOgbmggY8O0bmc8L3NwYW4+YDpgPHNwYW4gY2xhc3M9ImVyciI+JHtfYWMuZXJyb3J9PC9zcGFuPmA7aWYoX2FjLm9rKV9RKHRydWUpO31jYXRjaChlKXtpZighZS5fbG9nZ2VkKV91KGDEkMSDbmcgbmjhuq1wIHRo4bqldCBi4bqhaTogJHtlJiZlLm1lc3NhZ2V8fGV9YCwiTOG7lkkiKTtfYSgibG9naW5TdGF0ZSIpLmlubmVySFRNTD1gPHNwYW4gY2xhc3M9ImVyciI+JHtlfTwvc3Bhbj5gO31fTShfYSgiYnRuTG9naW4iKSxmYWxzZSk7fTtfYSgiYnRuTG9nb3V0Iikub25jbGljaz1hc3luYygpPT57X3YoIsSQxINuZyB4deG6pXQiKTt0cnl7YXdhaXQgX08oIi9hcGkvbG9nb3V0Iix7fSk7fWNhdGNoe31fUShmYWxzZSk7X3UoIsSQxINuZyB4deG6pXQgdGjDoG5oIGPDtG5nIiwiT0siKTt9O19hKCJidG5VcGxvYWQiKS5vbmNsaWNrPWFzeW5jKCk9PntpZighX2Ipe2FsZXJ0KCJIw6N5IGNo4buNbiDhuqNuaCB0csaw4bubYy4iKTtyZXR1cm47fWlmKF9iZSYmX2wmJiFfbSl7X2EoInR1cm5zdGlsZUJveCIpLnN0eWxlLmRpc3BsYXk9ImJsb2NrIjtfYSgidXBsb2FkU3RhdGUiKS5pbm5lckhUTUw9YDxzcGFuIGNsYXNzPSJlcnIiPkhvw6BuIHRow6BuaCB4w6FjIG1pbmggY2jhu5FuZyBib3Qg4bufIGLGsOG7m2MgMSBy4buTaSBi4bqlbSB1cGxvYWQgbOG6oWkuPC9zcGFuPmA7cmV0dXJuO31fdigiVXBsb2FkIGF2YXRhciIpO19NKF9hKCJidG5VcGxvYWQiKSx0cnVlLCLEkGFuZyB1cGxvYWQuLi4iKTtfYSgidXBsb2FkU3RhdGUiKS50ZXh0Q29udGVudD0ixJBhbmcgdXBsb2FkLi4uIjtjb25zdCBfYWY9cGVyZm9ybWFuY2Uubm93KCk7dHJ5e2NvbnN0IF9aPWF3YWl0IF9JKCtfYSgibWFpblNpemUiKS52YWx1ZSwrX2EoIm1haW5RIikudmFsdWUsZmFsc2UpO2NvbnN0IF9haT1hd2FpdCBfSSgrX2EoInRuU2l6ZSIpLnZhbHVlLCtfYSgidG5RIikudmFsdWUsdHJ1ZSk7X3UoYOG6om5oIHh14bqldCB04burIGNhbnZhczogY2jDrW5oICR7X2EoIm1haW5TaXplIikudmFsdWV9w5cke19hKCJtYWluU2l6ZSIpLnZhbHVlfSBgK2BxJHtfYSgibWFpblEiKS52YWx1ZX0sICR7X1ouYnl0ZXMubGVuZ3RofSBieXRlOyB0aHVtYm5haWwgJHtfYSgidG5TaXplIikudmFsdWV9w5cke19hKCJ0blNpemUiKS52YWx1ZX0gYCtgcSR7X2EoInRuUSIpLnZhbHVlfSwgJHtfYWkuYnl0ZXMubGVuZ3RofSBieXRlOyB6b29tPSR7X2MudG9GaXhlZCgzKX0sIGArYG9mZnNldCBjcm9wPSgke01hdGgucm91bmQoX2UpfSwgJHtNYXRoLnJvdW5kKF9mKX0pYCk7X3UoYFjhu60gbMO9IOG6o25oIHThu7EgxJHhu5luZzogY2jhu5FuZyB24buhICsgbMOgbSBuw6l0LCBzY2FsZSBjaMOtbmg9JHtfWi5yYXRpby50b0ZpeGVkKDMpfSwgYCtgdW5zaGFycCBjaMOtbmg9JHtfWi5hbW91bnQudG9GaXhlZCgyKX0gKG5nxrDhu6FuZyAke19aLnRocmVzaG9sZH0pOyBgK2BzY2FsZSB0aHVtYm5haWw9JHtfYWkucmF0aW8udG9GaXhlZCgzKX0sIHVuc2hhcnAgdGh1bWJuYWlsPSR7X2FpLmFtb3VudC50b0ZpeGVkKDIpfSBgK2AobmfGsOG7oW5nICR7X2FpLnRocmVzaG9sZH0pYCk7Y29uc3QgX2FjPWF3YWl0IF9PKCIvYXBpL3VwbG9hZCIsey4uLl9OKCksbWFpbl9iNjQ6X0ooX1ouYnl0ZXMpLHRuX2I2NDpfSihfYWkuYnl0ZXMpfSk7X1AoX2FjKTtpZihfYWMub2spe19RKHRydWUpO19hKCJ1cGxvYWRTdGF0ZSIpLmlubmVySFRNTD1gPHNwYW4gY2xhc3M9Im9rIj5UaMOgbmggY8O0bmc8L3NwYW4+YDt9ZWxzZXtpZihfYmUmJl9sJiYvY2jhu5FuZyBib3QvLnRlc3QoX2FjLmVycm9yfHwiIikpX2EoInR1cm5zdGlsZUJveCIpLnN0eWxlLmRpc3BsYXk9ImJsb2NrIjtfYSgidXBsb2FkU3RhdGUiKS5pbm5lckhUTUw9YDxzcGFuIGNsYXNzPSJlcnIiPiR7X2FjLmVycm9yfTwvc3Bhbj5gO319Y2F0Y2goZSl7aWYoIWUuX2xvZ2dlZClfdShgVXBsb2FkIHRo4bqldCBi4bqhaTogJHtlJiZlLm1lc3NhZ2V8fGV9ICgke01hdGgucm91bmQocGVyZm9ybWFuY2Uubm93KCktX2FmKX1tcylgLCJM4buWSSIpO19hKCJ1cGxvYWRTdGF0ZSIpLmlubmVySFRNTD1gPHNwYW4gY2xhc3M9ImVyciI+JHtlfTwvc3Bhbj5gO31fTShfYSgiYnRuVXBsb2FkIiksZmFsc2UpO307ZnVuY3Rpb24gX2JiKCl7Y29uc3QgX2JjPWRvY3VtZW50LmRvY3VtZW50RWxlbWVudC5kYXRhc2V0LnRoZW1lPT09ImRhcmsiO19hKCJidG5UaGVtZSIpLnRleHRDb250ZW50PV9iYz8i4piAIjoi4pi+Ijtkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCdtZXRhW25hbWU9InRoZW1lLWNvbG9yIl0nKS5zZXRBdHRyaWJ1dGUoImNvbnRlbnQiLF9iYz8iIzBkMTMyMCI6IiNmZmY3ZjEiKTt9X2EoImJ0blRoZW1lIikub25jbGljaz0oKT0+e2NvbnN0IF9iZD1kb2N1bWVudC5kb2N1bWVudEVsZW1lbnQuZGF0YXNldC50aGVtZT09PSJkYXJrIj8ibGlnaHQiOiJkYXJrIjtkb2N1bWVudC5kb2N1bWVudEVsZW1lbnQuZGF0YXNldC50aGVtZT1fYmQ7dHJ5e2xvY2FsU3RvcmFnZS5zZXRJdGVtKCJ0aGVtZSIsX2JkKTt9Y2F0Y2h7fV9iYigpO2lmKF9uIT09bnVsbCYmd2luZG93LnR1cm5zdGlsZSl7dHJ5e3dpbmRvdy50dXJuc3RpbGUucmVtb3ZlKF9uKTt9Y2F0Y2h7fV9uPW51bGw7X209IiI7aWYod2luZG93Lm9uVHVybnN0aWxlTG9hZCl3aW5kb3cub25UdXJuc3RpbGVMb2FkKCk7fX07X2JiKCk7X3AoKTs8L3NjcmlwdD4gPC9kaXY+PC9ib2R5PjwvaHRtbD4K";


// ---------------------------------------------------------------- chống lạm dụng (web công khai)
// Rate limit theo IP + khóa tạm theo tài khoản bằng KV binding
// RATE_LIMIT (tùy chọn: không gắn binding thì bỏ qua, không lỗi).
// Turnstile tùy chọn qua env.TURNSTILE_SECRET. KV là eventually
// consistent nên bộ đếm là giới hạn mềm, đủ để chặn dò mật khẩu tự động
// ở quy mô nhỏ; không thay thế rate limiting ở tầng Cloudflare.
export const RATE_LIMITS = {
  "/api/login": { kind: "login", limit: 10, windowSec: 600 },   // 10 lần/10 phút/IP
  "/api/upload": { kind: "upload", limit: 20, windowSec: 3600 }, // 20 lần/giờ/IP
};
export const ACCOUNT_FAIL_LIMIT = 5;        // 5 lần đăng nhập thất bại
export const ACCOUNT_FAIL_WINDOW_SEC = 900; // trong 15 phút
export const ACCOUNT_LOCK_SEC = 900;        // -> khóa tạm 15 phút
// Mã result Garena tính là đăng nhập thất bại để đếm khóa tài khoản.
// Captcha (105) và giới hạn IP/quốc gia (158/159) không tính.
const AUTH_FAILURE_RESULTS = new Set([3, 101, 103, 106, 157, 170, 173, 174]);
export const isAuthFailure = (e) => !!e && AUTH_FAILURE_RESULTS.has(e.result);

export class GuardError extends Error {
  constructor(message, status, retryAfter = null) {
    super(message); this.status = status; this.retryAfter = retryAfter;
  }
}
const retryText = (sec) => sec >= 120
  ? `khoảng ${Math.ceil(sec / 60)} phút` : `khoảng ${Math.max(1, sec)} giây`;
export const clientIp = (request) =>
  (request.headers.get("CF-Connecting-IP") ||
   (request.headers.get("X-Forwarded-For") || "").split(",")[0] ||
   "unknown").trim() || "unknown";

async function kvGetJson(kv, key) {
  const raw = await kv.get(key);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

// Đếm theo cửa sổ cố định. Trả { allowed, retryAfter?, limit, windowSec }.
export async function checkIpRateLimit(env, ip, path, now = Date.now()) {
  const cfg = RATE_LIMITS[path];
  if (!cfg || !env || !env.RATE_LIMIT) return { allowed: true, skipped: true };
  const nowSec = Math.floor(now / 1000);
  const windowStart = Math.floor(nowSec / cfg.windowSec) * cfg.windowSec;
  const key = `rl:ip:${cfg.kind}:${ip}:${windowStart}`;
  const count = parseInt((await env.RATE_LIMIT.get(key)) || "0", 10) || 0;
  if (count >= cfg.limit)
    return { allowed: false, limit: cfg.limit, windowSec: cfg.windowSec,
             retryAfter: Math.max(1, windowStart + cfg.windowSec - nowSec) };
  await env.RATE_LIMIT.put(key, String(count + 1),
    { expirationTtl: cfg.windowSec + 60 });
  return { allowed: true, count: count + 1, limit: cfg.limit, windowSec: cfg.windowSec };
}

export async function accountHash(account) {
  const normalized = String(account || "").trim().toLowerCase();
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(normalized));
  return toHex(new Uint8Array(digest));
}
const accountKey = async (account) => `fail:acct:${await accountHash(account)}`;

export async function checkAccountLock(env, account, now = Date.now()) {
  if (!env || !env.RATE_LIMIT || !account) return { allowed: true, skipped: true };
  const data = await kvGetJson(env.RATE_LIMIT, await accountKey(account));
  if (data && data.lockedUntil > now)
    return { allowed: false,
             retryAfter: Math.max(1, Math.ceil((data.lockedUntil - now) / 1000)) };
  return { allowed: true };
}

export async function recordLoginFailure(env, account, now = Date.now()) {
  if (!env || !env.RATE_LIMIT || !account) return { skipped: true };
  const key = await accountKey(account);
  let data = await kvGetJson(env.RATE_LIMIT, key);
  if (!data || now - (data.firstAt || 0) > ACCOUNT_FAIL_WINDOW_SEC * 1000)
    data = { count: 0, firstAt: now, lockedUntil: 0 };
  if (data.lockedUntil > now)
    return { count: data.count, locked: true,
             retryAfter: Math.ceil((data.lockedUntil - now) / 1000) };
  data.count += 1;
  if (data.count >= ACCOUNT_FAIL_LIMIT) data.lockedUntil = now + ACCOUNT_LOCK_SEC * 1000;
  await env.RATE_LIMIT.put(key, JSON.stringify(data),
    { expirationTtl: ACCOUNT_LOCK_SEC + ACCOUNT_FAIL_WINDOW_SEC });
  return { count: data.count, locked: data.lockedUntil > now,
           retryAfter: data.lockedUntil > now ? ACCOUNT_LOCK_SEC : null };
}

export async function clearLoginFailures(env, account) {
  if (!env || !env.RATE_LIMIT || !account) return;
  await env.RATE_LIMIT.delete(await accountKey(account));
}

// Turnstile tùy chọn: không đặt secret thì bỏ qua. Xác minh phía server
// qua siteverify; token dùng một lần nên frontend reset sau mỗi lượt.
export async function verifyTurnstile(env, token, ip, fetchFn = fetch) {
  if (!env || !env.TURNSTILE_SECRET) return { ok: true, skipped: true };
  if (!token) return { ok: false, reason: "missing-token" };
  try {
    const body = new URLSearchParams({
      secret: env.TURNSTILE_SECRET, response: token, remoteip: ip || "",
    });
    const res = await fetchFn(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      { method: "POST", body });
    const data = await res.json();
    return { ok: data && data.success === true,
             reason: data && data.success === true ? null : "invalid-token" };
  } catch { return { ok: false, reason: "verify-unreachable" }; }
}

// Security headers cho mọi response Worker (HTML + API + preview).
// CSP chặt vừa đủ: script/style inline của trang, ảnh blob/data +
// captcha Garena, iframe/script Turnstile khi bật, kết nối API cùng
// origin + Worker (bản Pages) + Turnstile.
export const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy": [
    "default-src 'none'",
    "script-src 'unsafe-inline' https://challenges.cloudflare.com",
    "style-src 'unsafe-inline'",
    "img-src 'self' data: blob: http://captcha.garena.com https://avatar.garenanow.com https://cdn.garenanow.com",
    "connect-src 'self' https://garena-avatar.grace-garena.workers.dev https://challenges.cloudflare.com",
    "frame-src https://challenges.cloudflare.com",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join("; "),
};

// ---------------------------------------------------------------- API handler
function detectAccountType(account, chosen) {
  if (chosen !== undefined && chosen !== null && chosen !== "" && chosen !== "auto")
    return parseInt(chosen, 10);
  if (account.includes("@")) return 2;
  if (/^\+?\d{9,15}$/.test(account)) return 3;
  return 1;
}
function deviceId(env) {
  if (env.DEVICE_ID && /^[0-9a-f]{16}$/i.test(env.DEVICE_ID)) return env.DEVICE_ID.toLowerCase();
  return DEFAULT_DEVICE_ID;
}
async function doLogin(connectFn, payload, logger, env, opts = {}) {
  const account = (payload.account || "").trim();
  const password = payload.password || "";
  if (!account || !password) throw new GarenaError("Thiếu tài khoản hoặc mật khẩu.");
  logger.addSecret(password);
  // Host/port cố định ở backend (frontend không gửi nữa). Vẫn giữ giới
  // hạn *.garenanow.com để Worker không bị lợi dụng làm TCP proxy.
  let host = DEFAULT_TCP_HOST;
  if (!/(^|\.)garenanow\.com$/.test(host)) host = "mconnect.gxx.garenanow.com";
  const client = new GarenaClient(host, DEFAULT_TCP_PORT, logger, connectFn);
  await client.connect();
  try {
    await client.login(account, password,
      detectAccountType(account, payload.account_type), deviceId(env),
      (payload.captcha_key || "").trim(), (payload.captcha || "").trim());
    await client.getSessionToken();
    if (opts.onLoginSuccess) await opts.onLoginSuccess();
  } catch (e) { await client.close(); throw e; }
  return client;
}
const b64decode = (s) => {
  const bin = atob(s), out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};

async function handleApi(connectFn, path, payload, logger, env, opts = {}) {
  if (path === "/api/login") {
    // Không dòng tổng kết: Login + session_token đã là kết quả dry-run.
    const client = await doLogin(connectFn, payload, logger, env, opts);
    const uid = Number(client.uid);
    await client.close();
    return { ok: true, uid };
  }
  if (path === "/api/logout") {
    // Worker không giữ phiên; frontend ghi 1 dòng đăng xuất thành công.
    return { ok: true };
  }
  if (path === "/api/upload") {
    if (!payload.account || !payload.password)
      throw new GarenaError("Hãy nhập tài khoản/mật khẩu rồi bấm Upload (Worker không giữ phiên đăng nhập).");
    let main, tn = new Uint8Array(0);
    try {
      main = b64decode(payload.main_b64 || "");
      if (payload.tn_b64) tn = b64decode(payload.tn_b64);
    } catch { throw new GarenaError("Dữ liệu ảnh gửi lên không hợp lệ."); }
    if (!main.length) throw new GarenaError("Chưa có ảnh chính.");
    // Đăng nhập mới + upload + UserInfoUpdate trong cùng một request:
    // kết nối TCP Garena chết sau ~60s im lặng nên không giữ phiên.
    let client = await doLogin(connectFn, payload, logger, env, opts);
    try {
      const model = DEFAULT_MODEL;
      const [md5hex, serverFilename, requestId] = await uploadImages(
        connectFn, client.uid, client.sessionToken, main, tn, model, logger,
        { pinHost: true });
      let avatarIdHex;
      try {
        avatarIdHex = await client.updateAvatar(serverFilename);
      } catch (e) {
        if (!String(e.message).includes("Chưa kết nối") &&
            !String(e.message).includes("bị đóng")) throw e;
        logger.log("UserInfoUpdate (295): kết nối TCP đã đóng, đăng nhập lại để chốt lại", "CẢNH BÁO");
        await client.close();
        client = await doLogin(connectFn, payload, logger, env, opts);
        avatarIdHex = await client.updateAvatar(serverFilename);
      }
      const uid = Number(client.uid);
      const avatarUrl = `http://avatar.garenanow.com/avatar/user/${uid}/${md5hex}.jpg`;
      return { ok: true, uid,
               md5: md5hex, avatar_id: avatarIdHex,
               avatar_id_len: avatarIdHex ? avatarIdHex.length : 0,
               avatar_url: avatarUrl, server_filename: serverFilename,
               request_id: requestId,
               preview_file: serverFilename || requestId };
    } finally { await client.close(); }
  }
  throw new GarenaError(`Đường dẫn không hỗ trợ: ${path}`);
}

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const self = new URL(request.url).origin;
  const allowed = origin === self ||
    /^https:\/\/[a-z0-9-]+\.github\.io$/i.test(origin) ||
    /^https:\/\/([a-z0-9-]+\.)+pages\.dev$/i.test(origin);
  if (!allowed) return {};
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
}
const json = (obj, status, extra = {}) => new Response(JSON.stringify(obj), {
  status, headers: { "Content-Type": "application/json; charset=utf-8",
                     ...SECURITY_HEADERS, ...extra },
});
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = corsHeaders(request);
    if (request.method === "OPTIONS")
      return new Response(null, { status: 204, headers: { ...cors, ...SECURITY_HEADERS } });
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html"))
      return new Response(dec.decode(b64decode(HTML_B64)), {
        headers: { "Content-Type": "text/html; charset=utf-8",
                   "Cache-Control": "no-store", ...SECURITY_HEADERS } });
    if (url.pathname.startsWith("/api/")) {
      if (request.method === "GET" && url.pathname === "/api/status")
        return json({ ok: true, logged_in: false, uid: null }, 200, cors);
      if (request.method === "GET" && url.pathname === "/api/preview") {
        // Ảnh xem trước: proxy qua Worker để tránh mixed-content http.
        // Frontend fetch rồi tạo blob URL cho thẻ img.
        const file = url.searchParams.get("file") || "";
        const logger = new Logger();
        if (!isValidPreviewFile(file))
          return json({ ok: false, error: "Tham số file không hợp lệ.", log: [] }, 400, cors);
        const previewT0 = Date.now();
        try {
          const { connect } = await import("cloudflare:sockets");
          const [status, headers, body] = await fetchPreview(connect, file, logger);
          if (status !== 200 || !body.length) {
            logger.timed(`preview thất bại: HTTP ${status}, nhận ${body.length} byte`,
              previewT0, "", "CẢNH BÁO");
            return json({ ok: false,
              error: `Server ảnh trả HTTP ${status} (${body.length} byte) cho file ${file}.`,
              log: logger.lines }, 502, cors);
          }
          return new Response(body, { status: 200, headers: {
            "Content-Type": headers["content-type"] || "image/jpeg",
            "Cache-Control": "private, max-age=300", ...SECURITY_HEADERS, ...cors } });
        } catch (e) {
          logger.log(errorLogLine(e), "CẢNH BÁO");
          return json({ ok: false, error: e.message || String(e),
                        log: logger.lines }, 502, cors);
        }
      }
      if (request.method !== "POST")
        return json({ ok: false, error: "Method không hỗ trợ", log: [] }, 405, cors);
      let payload;
      try { payload = await request.json(); }
      catch { return json({ ok: false, error: "JSON không hợp lệ", log: [] }, 400, cors); }
      const logger = new Logger();
      const guarded = url.pathname === "/api/login" || url.pathname === "/api/upload";
      const ip = clientIp(request);
      const account = typeof payload.account === "string" ? payload.account.trim() : "";
      let loginSucceeded = false;
      if (guarded) {
        try {
          const ipCheck = await checkIpRateLimit(env, ip, url.pathname);
          if (!ipCheck.allowed) throw new GuardError(
            `Bạn thao tác quá nhanh. Vui lòng thử lại sau ${retryText(ipCheck.retryAfter)}.`,
            429, ipCheck.retryAfter);
          const lock = await checkAccountLock(env, account);
          if (!lock.allowed) throw new GuardError(
            `Đăng nhập tạm thời bị giới hạn do nhiều lần thất bại. ` +
            `Vui lòng thử lại sau ${retryText(lock.retryAfter)}.`,
            429, lock.retryAfter);
          const ts = await verifyTurnstile(env, payload.turnstile_token, ip);
          if (!ts.ok) throw new GuardError(
            "Xác minh chống bot chưa hoàn tất. Hãy hoàn thành xác minh rồi thử lại.",
            403);
        } catch (e) {
          if (e instanceof GuardError) {
            logger.log(e.message, "CẢNH BÁO");
            return json({ ok: false, error: e.message, result: null,
                          retry_after: e.retryAfter, log: logger.lines },
                        e.status,
                        { ...cors,
                          ...(e.retryAfter ? { "Retry-After": String(e.retryAfter) } : {}) });
          }
          // KV/siteverify lỗi hạ tầng: không chặn người dùng thật, chỉ ghi log.
          logger.log("Chống lạm dụng: kiểm tra giới hạn gặp lỗi, bỏ qua lượt này", "CẢNH BÁO");
        }
      }
      try {
        const { connect } = await import("cloudflare:sockets");
        const result = await handleApi(connect, url.pathname, payload, logger, env, {
          onLoginSuccess: async () => {
            loginSucceeded = true;
            try { await clearLoginFailures(env, account); } catch {}
          },
        });
        result.log = logger.lines;
        return json(result, 200, cors);
      } catch (e) {
        if (guarded && !loginSucceeded && isAuthFailure(e)) {
          try {
            const rec = await recordLoginFailure(env, account);
            if (rec && rec.locked)
              logger.log("Đăng nhập thất bại nhiều lần: tạm khóa đăng nhập tài khoản này 15 phút",
                         "CẢNH BÁO");
          } catch {}
        }
        // Đúng 1 dòng lỗi ngắn (captcha cũng chỉ dòng này: result=105).
        logger.log(errorLogLine(e), "LỖI");
        const out = { ok: false, error: e.message || String(e),
                      result: e.result ?? null, log: logger.lines };
        if (e.result === 105) {
          const key = crypto.randomUUID().replace(/-/g, "");
          out.need_captcha = true;
          out.captcha_key = key;
          out.captcha_url = `http://captcha.garena.com/image?key=${key}`;
        }
        return json(out, 200, cors);
      }
    }
    return json({ ok: false, error: "Không tìm thấy" }, 404, cors);
  },
};
