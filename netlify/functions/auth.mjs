import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const STORE_NAME = "xiaoyao-auth";
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const ADMIN_EMAIL = "3977251707@qq.com";
const ADMIN_SALT = "480781734bb66a80bd6a4e1d9a2cd544";
const ADMIN_HASH = "55b0505968167dba04f49e2cd0e36dbe3f348fb96728b2415d19c2a8ec01320d4db32cf583d969fe8a1e3745e76cd2ca8eda00de186b883bbef478f5ae21e6ae";

const MAX_DRIVE_FILE_BYTES = 2.5 * 1024 * 1024; // 2.5 MB
const MAX_DRIVE_FILES = 50;
const RESET_CODE_TTL_MS = 10 * 60 * 1000; // 10 minutes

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
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function verifyPassword(password, salt, expectedHex) {
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function sha256(str) {
  return crypto.createHash("sha256").update(str).digest("hex");
}

function getUserKey(email) {
  return `user/${sha256(email)}`;
}
function getSettingsKey(email) {
  return `settings/${sha256(email)}`;
}
function getSessionKey(token) {
  return `session/${sha256(token)}`;
}
function getResetKey(email) {
  return `reset/${sha256(email)}`;
}

function extractToken(req) {
  const auth = req.headers.get("authorization") || "";
  const match = auth.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}

function isAdminEmail(email) {
  return String(email || "").trim().toLowerCase() === ADMIN_EMAIL;
}

async function getUserIndex(store) {
  const list = await store.get("users/index", { type: "json" });
  return Array.isArray(list) ? list : [];
}

async function saveUserIndex(store, list) {
  await store.setJSON("users/index", list);
}

async function ensureAdmin(store) {
  const adminKey = getUserKey(ADMIN_EMAIL);
  let admin = await store.get(adminKey, { type: "json" });
  if (!admin) {
    admin = {
      email: ADMIN_EMAIL,
      salt: ADMIN_SALT,
      hash: ADMIN_HASH,
      role: "admin",
      banned: false,
      createdAt: Date.now()
    };
    await store.setJSON(adminKey, admin);
  } else if (admin.role !== "admin") {
    admin.role = "admin";
    admin.banned = false;
    await store.setJSON(adminKey, admin);
  }
  const index = await getUserIndex(store);
  if (!index.includes(ADMIN_EMAIL)) {
    index.unshift(ADMIN_EMAIL);
    await saveUserIndex(store, index);
  }
  return admin;
}

async function requireSession(store, req) {
  const token = extractToken(req);
  if (!token) return { error: jsonResp(401, { ok: false, error: "请先登录" }) };
  const session = await store.get(getSessionKey(token), { type: "json" });
  if (!session || !session.email) {
    return { error: jsonResp(401, { ok: false, error: "登录已失效，请重新登录" }) };
  }
  const user = await store.get(getUserKey(session.email), { type: "json" });
  if (!user) {
    await store.delete(getSessionKey(token));
    return { error: jsonResp(401, { ok: false, error: "账号不存在，请重新登录" }) };
  }
  if (user.banned && !isAdminEmail(user.email)) {
    await store.delete(getSessionKey(token));
    return { error: jsonResp(403, { ok: false, error: "该账号已被管理员封禁，无法访问。" }) };
  }
  return {
    token,
    user,
    email: user.email,
    isAdmin: isAdminEmail(user.email) || user.role === "admin"
  };
}

function sanitizeSettings(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  const keysIn = src.apiKeys && typeof src.apiKeys === "object" ? src.apiKeys : {};
  return {
    apiKeys: {
      deepseek: String(keysIn.deepseek || "").trim().slice(0, 512),
      openai: String(keysIn.openai || "").trim().slice(0, 512),
      codex: String(keysIn.codex || "").trim().slice(0, 512),
      gemini: String(keysIn.gemini || "").trim().slice(0, 512),
      custom: String(keysIn.custom || "").trim().slice(0, 512)
    },
    customBaseUrl: String(src.customBaseUrl || "").trim().slice(0, 512),
    customModel: String(src.customModel || "").trim().slice(0, 128),
    provider: String(src.provider || "deepseek").trim().slice(0, 32),
    model: String(src.model || "deepseek-chat").trim().slice(0, 128),
    temperature: Number.isFinite(Number(src.temperature)) ? Math.min(2, Math.max(0, Number(src.temperature))) : 0.85,
    updatedAt: Date.now()
  };
}

async function getAnnouncement(store) {
  const ann = await store.get("site/announcement", { type: "json" });
  return ann || {
    title: "欢迎来到逍遥不是逍遥王4323的工具站",
    content: "每日更新通知将在这里展示。管理员可在「管理后台」随时修改公告内容。",
    updatedAt: Date.now(),
    updatedBy: ADMIN_EMAIL
  };
}

async function getMessages(store) {
  const list = await store.get("messages/index", { type: "json" });
  return Array.isArray(list) ? list : [];
}

async function getDriveIndex(store) {
  const list = await store.get("drive/index", { type: "json" });
  return Array.isArray(list) ? list : [];
}

export default async (req) => {
  const store = getStore({ name: STORE_NAME, consistency: "strong" });
  await ensureAdmin(store);

  if (req.method === "GET") {
    const auth = await requireSession(store, req);
    if (auth.error) return auth.error;
    const url = new URL(req.url);
    const resp = { ok: true, email: auth.email, isAdmin: auth.isAdmin };
    if (url.searchParams.get("include") === "settings") {
      resp.settings = (await store.get(getSettingsKey(auth.email), { type: "json" })) || null;
      resp.announcement = await getAnnouncement(store);
    }
    return jsonResp(200, resp);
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

  if (action === "logout") {
    const token = extractToken(req);
    if (token) await store.delete(getSessionKey(token));
    return jsonResp(200, { ok: true });
  }

  if (action === "send_reset_code") {
    const email = String(body.email || "").trim().toLowerCase();
    if (!EMAIL_RE.test(email)) return jsonResp(400, { ok: false, error: "请输入有效的邮箱地址。" });
    const user = await store.get(getUserKey(email), { type: "json" });
    if (!user) return jsonResp(404, { ok: false, error: "该邮箱尚未注册。" });
    const resendKey = process.env.RESEND_API_KEY || "";
    const mailFrom = process.env.MAIL_FROM || "onboarding@resend.dev";
    if (!resendKey) {
      return jsonResp(503, {
        ok: false,
        error: "暂未配置邮件发送服务（RESEND_API_KEY）。请管理员在 Netlify 环境变量中添加后再试。"
      });
    }
    const code = String(crypto.randomInt(100000, 1000000));
    const salt = crypto.randomBytes(12).toString("hex");
    await store.setJSON(getResetKey(email), {
      salt,
      codeHash: sha256(`${salt}:${code}`),
      expiresAt: Date.now() + RESET_CODE_TTL_MS
    });
    try {
      const mailResp = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${resendKey}`
        },
        body: JSON.stringify({
          from: mailFrom,
          to: [email],
          subject: "【逍遥工具站】重置密码验证码",
          html: `<div style="font-family:sans-serif;line-height:1.7;">
            <p>你好，</p>
            <p>你正在申请重置「逍遥不是逍遥王4323的工具站」账号密码，验证码为：</p>
            <p style="font-size:26px;font-weight:700;letter-spacing:4px;color:#38bdf8;">${code}</p>
            <p>验证码 10 分钟内有效。如果不是本人操作，请忽略此邮件。</p>
          </div>`
        })
      });
      if (!mailResp.ok) {
        const errText = await mailResp.text();
        return jsonResp(502, { ok: false, error: `邮件发送失败：${errText.slice(0, 120)}` });
      }
      return jsonResp(200, { ok: true, message: "验证码已发送到你的邮箱，10 分钟内有效。" });
    } catch {
      return jsonResp(502, { ok: false, error: "邮件服务请求失败，请稍后重试。" });
    }
  }

  if (action === "reset_password") {
    const email = String(body.email || "").trim().toLowerCase();
    const code = String(body.code || "").trim();
    const newPassword = String(body.newPassword || "");
    if (!EMAIL_RE.test(email)) return jsonResp(400, { ok: false, error: "请输入有效的邮箱地址。" });
    if (!/^\d{6}$/.test(code)) return jsonResp(400, { ok: false, error: "请输入 6 位数字验证码。" });
    if (newPassword.length < 6) return jsonResp(400, { ok: false, error: "新密码至少需要 6 位。" });

    const resetRec = await store.get(getResetKey(email), { type: "json" });
    if (!resetRec || Date.now() > resetRec.expiresAt) {
      return jsonResp(400, { ok: false, error: "验证码已过期或不存在，请重新获取。" });
    }
    if (sha256(`${resetRec.salt}:${code}`) !== resetRec.codeHash) {
      return jsonResp(400, { ok: false, error: "验证码不正确，请检查后重试。" });
    }

    const userKey = getUserKey(email);
    const user = await store.get(userKey, { type: "json" });
    if (!user) return jsonResp(404, { ok: false, error: "账号不存在。" });

    const newSalt = crypto.randomBytes(16).toString("hex");
    user.salt = newSalt;
    user.hash = hashPassword(newPassword, newSalt);
    await store.setJSON(userKey, user);
    await store.delete(getResetKey(email));
    return jsonResp(200, { ok: true, message: "密码已重置，请使用新密码登录。" });
  }

  if (action === "register" || action === "login") {
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!EMAIL_RE.test(email)) return jsonResp(400, { ok: false, error: "请输入有效的邮箱地址。" });

    if (action === "register") {
      if (password.length < 6) return jsonResp(400, { ok: false, error: "密码长度至少需要 6 位。" });
      if (password.length > 128) return jsonResp(400, { ok: false, error: "密码过长。" });
      const userKey = getUserKey(email);
      const existing = await store.get(userKey, { type: "json" });
      if (existing) return jsonResp(409, { ok: false, error: "该邮箱已注册，请直接切换到「登录」。" });

      const salt = crypto.randomBytes(16).toString("hex");
      const hash = hashPassword(password, salt);
      await store.setJSON(userKey, {
        email,
        salt,
        hash,
        role: isAdminEmail(email) ? "admin" : "user",
        banned: false,
        createdAt: Date.now()
      });

      const index = await getUserIndex(store);
      if (!index.includes(email)) {
        index.push(email);
        await saveUserIndex(store, index);
      }

      const token = crypto.randomBytes(32).toString("hex");
      await store.setJSON(getSessionKey(token), { email, createdAt: Date.now() });
      return jsonResp(201, {
        ok: true,
        email,
        token,
        isAdmin: isAdminEmail(email),
        settings: null,
        announcement: await getAnnouncement(store)
      });
    }

    if (!password) return jsonResp(400, { ok: false, error: "请输入密码。" });
    const user = await store.get(getUserKey(email), { type: "json" });
    if (!user) return jsonResp(404, { ok: false, error: "该邮箱尚未注册，请先切换到「注册账号」。" });
    if (user.banned && !isAdminEmail(user.email)) {
      return jsonResp(403, { ok: false, error: "该账号已被管理员封禁，请联系管理员。" });
    }
    if (!verifyPassword(password, user.salt, user.hash)) {
      return jsonResp(401, { ok: false, error: "密码错误，请重试。" });
    }

    const token = crypto.randomBytes(32).toString("hex");
    await store.setJSON(getSessionKey(token), { email: user.email, createdAt: Date.now() });
    const settings = await store.get(getSettingsKey(user.email), { type: "json" });
    return jsonResp(200, {
      ok: true,
      email: user.email,
      token,
      isAdmin: isAdminEmail(user.email) || user.role === "admin",
      settings: settings || null,
      announcement: await getAnnouncement(store)
    });
  }

  const auth = await requireSession(store, req);
  if (auth.error) return auth.error;

  if (action === "get_settings") {
    return jsonResp(200, { ok: true, settings: (await store.get(getSettingsKey(auth.email), { type: "json" })) || null });
  }
  if (action === "save_settings") {
    const clean = sanitizeSettings(body.settings);
    await store.setJSON(getSettingsKey(auth.email), clean);
    return jsonResp(200, { ok: true, settings: clean });
  }

  if (action === "get_announcement") {
    return jsonResp(200, { ok: true, announcement: await getAnnouncement(store) });
  }
  if (action === "set_announcement") {
    if (!auth.isAdmin) return jsonResp(403, { ok: false, error: "仅管理员可以修改公告。" });
    const title = String(body.title || "").trim().slice(0, 120) || "每日更新通知";
    const content = String(body.content || "").trim().slice(0, 2000);
    if (!content) return jsonResp(400, { ok: false, error: "公告内容不能为空。" });
    const announcement = { title, content, updatedAt: Date.now(), updatedBy: auth.email };
    await store.setJSON("site/announcement", announcement);
    return jsonResp(200, { ok: true, announcement });
  }

  if (action === "submit_message") {
    const content = String(body.content || "").trim().slice(0, 1000);
    if (!content) return jsonResp(400, { ok: false, error: "请输入留言内容。" });
    const list = await getMessages(store);
    list.unshift({
      id: crypto.randomBytes(8).toString("hex"),
      email: auth.email,
      content,
      createdAt: Date.now()
    });
    if (list.length > 200) list.length = 200;
    await store.setJSON("messages/index", list);
    return jsonResp(201, { ok: true, message: "留言已提交，仅管理员可见。" });
  }
  if (action === "admin_list_messages") {
    if (!auth.isAdmin) return jsonResp(403, { ok: false, error: "仅管理员可查看留言板。" });
    return jsonResp(200, { ok: true, messages: await getMessages(store) });
  }
  if (action === "admin_delete_message") {
    if (!auth.isAdmin) return jsonResp(403, { ok: false, error: "仅管理员可删除留言。" });
    const id = String(body.id || "").trim();
    const list = (await getMessages(store)).filter((m) => m.id !== id);
    await store.setJSON("messages/index", list);
    return jsonResp(200, { ok: true, messages: list });
  }

  if (action === "admin_list_users") {
    if (!auth.isAdmin) return jsonResp(403, { ok: false, error: "仅管理员可访问。" });
    const index = await getUserIndex(store);
    const users = [];
    for (const email of index) {
      const u = await store.get(getUserKey(email), { type: "json" });
      if (u) {
        users.push({
          email: u.email,
          role: isAdminEmail(u.email) ? "admin" : (u.role || "user"),
          banned: !!u.banned,
          createdAt: u.createdAt || 0
        });
      }
    }
    return jsonResp(200, { ok: true, users });
  }
  if (action === "admin_set_ban") {
    if (!auth.isAdmin) return jsonResp(403, { ok: false, error: "仅管理员可操作。" });
    const target = String(body.email || "").trim().toLowerCase();
    const banned = !!body.banned;
    if (isAdminEmail(target)) return jsonResp(400, { ok: false, error: "不能封禁管理员账号。" });
    const key = getUserKey(target);
    const user = await store.get(key, { type: "json" });
    if (!user) return jsonResp(404, { ok: false, error: "未找到该用户。" });
    user.banned = banned;
    await store.setJSON(key, user);
    return jsonResp(200, { ok: true, email: target, banned });
  }
  if (action === "admin_delete_user") {
    if (!auth.isAdmin) return jsonResp(403, { ok: false, error: "仅管理员可操作。" });
    const target = String(body.email || "").trim().toLowerCase();
    if (isAdminEmail(target)) return jsonResp(400, { ok: false, error: "不能删除管理员账号。" });
    await store.delete(getUserKey(target));
    await store.delete(getSettingsKey(target));
    const index = (await getUserIndex(store)).filter((e) => e !== target);
    await saveUserIndex(store, index);
    return jsonResp(200, { ok: true });
  }

  if (action === "drive_list") {
    return jsonResp(200, { ok: true, files: await getDriveIndex(store) });
  }
  if (action === "drive_upload") {
    const name = String(body.name || "").trim().slice(0, 120);
    const mime = String(body.mime || "application/octet-stream").trim().slice(0, 120);
    const dataBase64 = String(body.dataBase64 || "");
    if (!name || !dataBase64) return jsonResp(400, { ok: false, error: "请选择有效文件。" });
    const approxBytes = Math.floor((dataBase64.length * 3) / 4);
    if (approxBytes > MAX_DRIVE_FILE_BYTES) {
      return jsonResp(413, { ok: false, error: "文件超过 2.5 MB 上限，请选择更小的文件。" });
    }
    const list = await getDriveIndex(store);
    if (list.length >= MAX_DRIVE_FILES) {
      return jsonResp(400, { ok: false, error: `临时网盘最多存放 ${MAX_DRIVE_FILES} 个文件，请先清理旧文件。` });
    }
    const id = crypto.randomBytes(10).toString("hex");
    await store.setJSON(`drive/file/${id}`, { name, mime, dataBase64 });
    const meta = {
      id,
      name,
      size: Number(body.size) || approxBytes,
      mime,
      uploadedBy: auth.email,
      uploadedAt: Date.now()
    };
    list.unshift(meta);
    await store.setJSON("drive/index", list);
    return jsonResp(201, { ok: true, file: meta, files: list });
  }
  if (action === "drive_download") {
    const id = String(body.id || "").trim();
    if (!id) return jsonResp(400, { ok: false, error: "缺少文件 ID。" });
    const rec = await store.get(`drive/file/${id}`, { type: "json" });
    if (!rec) return jsonResp(404, { ok: false, error: "文件不存在或已被删除。" });
    return jsonResp(200, { ok: true, file: rec });
  }
  if (action === "drive_delete") {
    const id = String(body.id || "").trim();
    const list = await getDriveIndex(store);
    const target = list.find((f) => f.id === id);
    if (!target) return jsonResp(404, { ok: false, error: "文件不存在。" });
    if (!auth.isAdmin && target.uploadedBy !== auth.email) {
      return jsonResp(403, { ok: false, error: "仅上传者或管理员可以删除该文件。" });
    }
    await store.delete(`drive/file/${id}`);
    const next = list.filter((f) => f.id !== id);
    await store.setJSON("drive/index", next);
    return jsonResp(200, { ok: true, files: next });
  }

  return jsonResp(400, { ok: false, error: "未知操作" });
};
