import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const STORE_NAME = "xiaoyao-auth";
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function jsonResp(status, data) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function hashPassword(password, salt) {
  const derived = crypto.scryptSync(password, salt, 64);
  return derived.toString("hex");
}

function verifyPassword(password, salt, expectedHex) {
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function getUserKey(email) {
  const digest = crypto.createHash("sha256").update(email).digest("hex");
  return `user/${digest}`;
}

function getSettingsKey(email) {
  const digest = crypto.createHash("sha256").update(email).digest("hex");
  return `settings/${digest}`;
}

function getSessionKey(token) {
  const digest = crypto.createHash("sha256").update(token).digest("hex");
  return `session/${digest}`;
}

function extractToken(req) {
  const auth = req.headers.get("authorization") || "";
  const match = auth.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}

function sanitizeSettings(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  const keysIn = src.apiKeys && typeof src.apiKeys === "object" ? src.apiKeys : {};
  const apiKeys = {
    deepseek: String(keysIn.deepseek || "").trim().slice(0, 512),
    openai: String(keysIn.openai || "").trim().slice(0, 512),
    codex: String(keysIn.codex || "").trim().slice(0, 512),
    gemini: String(keysIn.gemini || "").trim().slice(0, 512),
    custom: String(keysIn.custom || "").trim().slice(0, 512)
  };
  return {
    apiKeys,
    customBaseUrl: String(src.customBaseUrl || "").trim().slice(0, 512),
    customModel: String(src.customModel || "").trim().slice(0, 128),
    provider: String(src.provider || "deepseek").trim().slice(0, 32),
    model: String(src.model || "deepseek-chat").trim().slice(0, 128),
    temperature: Number.isFinite(Number(src.temperature)) ? Math.min(2, Math.max(0, Number(src.temperature))) : 0.85,
    updatedAt: Date.now()
  };
}

export default async (req) => {
  const store = getStore({ name: STORE_NAME, consistency: "strong" });

  // GET: 验证当前登录会话（可带 ?include=settings 同时返回云端 API 配置）
  if (req.method === "GET") {
    const token = extractToken(req);
    if (!token) {
      return jsonResp(401, { ok: false, error: "未登录" });
    }
    const session = await store.get(getSessionKey(token), { type: "json" });
    if (!session || !session.email) {
      return jsonResp(401, { ok: false, error: "登录已失效，请重新登录" });
    }
    const url = new URL(req.url);
    if (url.searchParams.get("include") === "settings") {
      const settings = await store.get(getSettingsKey(session.email), { type: "json" });
      return jsonResp(200, { ok: true, email: session.email, settings: settings || null });
    }
    return jsonResp(200, { ok: true, email: session.email });
  }

  if (req.method !== "POST") {
    return jsonResp(405, { ok: false, error: "Method Not Allowed" });
  }

  let body;
  try {
    body = await req.json();
  } catch {
    return jsonResp(400, { ok: false, error: "请求格式错误" });
  }

  const action = String(body.action || "").trim();

  // 退出登录
  if (action === "logout") {
    const token = extractToken(req);
    if (token) {
      await store.delete(getSessionKey(token));
    }
    return jsonResp(200, { ok: true });
  }

  // 读取云端 API Key 与模型设置
  if (action === "get_settings") {
    const token = extractToken(req);
    if (!token) return jsonResp(401, { ok: false, error: "请先登录" });
    const session = await store.get(getSessionKey(token), { type: "json" });
    if (!session || !session.email) return jsonResp(401, { ok: false, error: "登录已失效，请重新登录" });
    const settings = await store.get(getSettingsKey(session.email), { type: "json" });
    return jsonResp(200, { ok: true, settings: settings || null });
  }

  // 保存云端 API Key 与模型设置（按账号隔离）
  if (action === "save_settings") {
    const token = extractToken(req);
    if (!token) return jsonResp(401, { ok: false, error: "请先登录" });
    const session = await store.get(getSessionKey(token), { type: "json" });
    if (!session || !session.email) return jsonResp(401, { ok: false, error: "登录已失效，请重新登录" });
    const clean = sanitizeSettings(body.settings);
    await store.setJSON(getSettingsKey(session.email), clean);
    return jsonResp(200, { ok: true, settings: clean });
  }

  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");

  if (!EMAIL_RE.test(email)) {
    return jsonResp(400, { ok: false, error: "请输入有效的邮箱地址。" });
  }

  if (action === "register") {
    if (password.length < 6) {
      return jsonResp(400, { ok: false, error: "密码长度至少需要 6 位。" });
    }
    if (password.length > 128) {
      return jsonResp(400, { ok: false, error: "密码过长。" });
    }

    const userKey = getUserKey(email);
    const existing = await store.get(userKey, { type: "json" });
    if (existing) {
      return jsonResp(409, { ok: false, error: "该邮箱已注册，请直接切换到「登录」。" });
    }

    const salt = crypto.randomBytes(16).toString("hex");
    const hash = hashPassword(password, salt);
    await store.setJSON(userKey, {
      email,
      salt,
      hash,
      createdAt: Date.now()
    });

    const token = crypto.randomBytes(32).toString("hex");
    await store.setJSON(getSessionKey(token), {
      email,
      createdAt: Date.now()
    });

    return jsonResp(201, { ok: true, email, token, settings: null });
  }

  if (action === "login") {
    if (!password) {
      return jsonResp(400, { ok: false, error: "请输入密码。" });
    }

    const user = await store.get(getUserKey(email), { type: "json" });
    if (!user) {
      return jsonResp(404, { ok: false, error: "该邮箱尚未注册，请先切换到「注册账号」。" });
    }

    const valid = verifyPassword(password, user.salt, user.hash);
    if (!valid) {
      return jsonResp(401, { ok: false, error: "密码错误，请重试。" });
    }

    const token = crypto.randomBytes(32).toString("hex");
    await store.setJSON(getSessionKey(token), {
      email: user.email,
      createdAt: Date.now()
    });

    const settings = await store.get(getSettingsKey(user.email), { type: "json" });
    return jsonResp(200, { ok: true, email: user.email, token, settings: settings || null });
  }

  return jsonResp(400, { ok: false, error: "未知操作" });
};
