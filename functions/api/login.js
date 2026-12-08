// functions/api/login.js 

function toHex(buffer) {
  return [...new Uint8Array(buffer)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return toHex(hash);
}

async function signHmacHex(payloadBase64Url, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(payloadBase64Url)
  );
  return toHex(sig);
}

function toBase64Url(str) {
  return btoa(unescape(encodeURIComponent(str)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

export async function onRequestPost(context) {
  const { request, env } = context;

  if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
    return jsonResponse(
      { ok: false, error: "Server chưa cấu hình biến môi trường bảo mật." },
      500
    );
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "Dữ liệu gửi lên không hợp lệ." }, 400);
  }

  const inputPassword = typeof body?.password === "string" ? body.password : "";
  if (!inputPassword) {
    return jsonResponse({ ok: false, error: "Vui lòng nhập mật khẩu." }, 400);
  }

  // So sánh hash SHA-256 theo thời gian hằng định để tránh timing attack
  const inputHash = await sha256Hex(inputPassword);
  const expectedHash = await sha256Hex(env.ADMIN_PASSWORD);

  if (!timingSafeEqualHex(inputHash, expectedHash)) {
    return jsonResponse({ ok: false, error: "Mật khẩu không chính xác." }, 401);
  }

  // Tạo payload token có thời hạn 24 giờ
  const exp = Date.now() + 24 * 60 * 60 * 1000;
  const payloadB64 = toBase64Url(JSON.stringify({ role: "admin", exp }));
  const signatureHex = await signHmacHex(payloadB64, env.SESSION_SECRET);
  const token = `${payloadB64}.${signatureHex}`;

  const cookieParts = [
    `cms_session=${token}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Strict",
    "Max-Age=86400",
  ];

  return jsonResponse(
    { ok: true, message: "Đăng nhập thành công.", expiresAt: exp },
    200,
    { "Set-Cookie": cookieParts.join("; ") }
  );
}

export async function onRequestGet() {
  return jsonResponse({ ok: false, error: "Method Not Allowed" }, 405);
}
