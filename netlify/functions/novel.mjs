import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const STORE_NAME = "xiaoyao-auth";
const FETCH_TIMEOUT_MS = 8500;
const USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

function jsonResp(status, data) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function sha256(str) {
  return crypto.createHash("sha256").update(str).digest("hex");
}

function extractToken(req) {
  const auth = req.headers.get("authorization") || "";
  const m = auth.match(/^Bearer\s+(.+)$/i);
  return m ? m[1].trim() : "";
}

async function requireLogin(req) {
  const token = extractToken(req);
  if (!token) return { error: jsonResp(401, { ok: false, error: "请先登录网站后再使用小说下载器。" }) };
  const store = getStore({ name: STORE_NAME, consistency: "strong" });
  const session = await store.get(`session/${sha256(token)}`, { type: "json" });
  if (!session || !session.email) {
    return { error: jsonResp(401, { ok: false, error: "登录已失效，请重新登录。" }) };
  }
  const user = await store.get(`user/${sha256(session.email)}`, { type: "json" });
  if (!user || (user.banned && user.role !== "admin")) {
    return { error: jsonResp(403, { ok: false, error: "账号无法使用该功能。" }) };
  }
  return { email: user.email };
}

function isSafeHttpUrl(raw) {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    const h = u.hostname.toLowerCase();
    if (
      h === "localhost" ||
      h === "127.0.0.1" ||
      h === "0.0.0.0" ||
      h.startsWith("10.") ||
      h.startsWith("192.168.") ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(h) ||
      h.endsWith(".local") ||
      h.includes(":")
    ) {
      return null;
    }
    return u;
  } catch {
    return null;
  }
}

function detectCharset(contentType, buf) {
  const ct = String(contentType || "").toLowerCase();
  const mCt = ct.match(/charset=([\w-]+)/);
  if (mCt) return normalizeCharset(mCt[1]);

  const head = new TextDecoder("latin1").decode(buf.slice(0, 4096)).toLowerCase();
  const mMeta = head.match(/charset=["']?\s*([\w-]+)/);
  if (mMeta) return normalizeCharset(mMeta[1]);

  return "utf-8";
}

function normalizeCharset(cs) {
  const c = String(cs || "").toLowerCase();
  if (c === "gbk" || c === "gb2312" || c === "gb18030") return "gb18030";
  if (c === "big5") return "big5";
  return "utf-8";
}

async function fetchHtml(urlStr) {
  const parsed = isSafeHttpUrl(urlStr);
  if (!parsed) throw new Error("不支持的网址（仅允许公网 http/https 链接）");

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const resp = await fetch(parsed.toString(), {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Referer": `${parsed.origin}/`
      }
    });
    if (!resp.ok) {
      throw new Error(`目标站点返回状态 ${resp.status}（可能开启了反爬/验证）`);
    }
    const arrayBuf = await resp.arrayBuffer();
    const u8 = new Uint8Array(arrayBuf);
    const charset = detectCharset(resp.headers.get("content-type"), u8);
    let html;
    try {
      html = new TextDecoder(charset).decode(u8);
    } catch {
      html = new TextDecoder("utf-8").decode(u8);
    }
    return { html, finalUrl: resp.url || parsed.toString() };
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error("请求目标站点超时（超过 8.5 秒），请重试或更换源站。");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function decodeEntities(str) {
  return String(str || "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      try { return String.fromCodePoint(parseInt(hex, 16)); } catch { return ""; }
    })
    .replace(/&#(\d+);/g, (_, num) => {
      try { return String.fromCodePoint(parseInt(num, 10)); } catch { return ""; }
    });
}

function stripTags(html) {
  return decodeEntities(
    String(html || "")
      .replace(/<script[\s\S]*?<\/script>/gi, "")
      .replace(/<style[\s\S]*?<\/style>/gi, "")
      .replace(/<noscript[\s\S]*?<\/noscript>/gi, "")
      .replace(/<br\s*\/?>/gi, "\n")
      .replace(/<\/(p|div|li|h[1-6]|tr)>/gi, "\n")
      .replace(/<[^>]+>/g, "")
  )
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n");
}

function getMeta(html, attrName, attrVal) {
  const re = new RegExp(`<meta[^>]+${attrName}=["']${attrVal}["'][^>]+content=["']([^"']+)["']`, "i");
  const m = html.match(re);
  if (m) return decodeEntities(m[1]).trim();
  const reRev = new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+${attrName}=["']${attrVal}["']`, "i");
  const m2 = html.match(reRev);
  return m2 ? decodeEntities(m2[1]).trim() : "";
}

function cleanBookTitle(raw) {
  return decodeEntities(raw || "")
    .replace(/[_|｜\-–—]\s*(最新章节|全文阅读|无弹窗|目录|爱书库|ishuku|52书库|52shuku|69书吧|nana00|笔趣阁).*$/i, "")
    .replace(/^\s*《|》\s*$/g, "")
    .trim();
}

function extractTitleAndAuthor(html) {
  let title =
    getMeta(html, "property", "og:title") ||
    getMeta(html, "property", "og:novel:book_name") ||
    "";
  if (!title) {
    const h1 = html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i);
    if (h1) title = stripTags(h1[1]).replace(/\s+/g, " ").trim();
  }
  if (!title) {
    const t = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    if (t) title = stripTags(t[1]).replace(/\s+/g, " ").trim();
  }
  title = cleanBookTitle(title);

  let author =
    getMeta(html, "property", "og:novel:author") ||
    getMeta(html, "name", "author") ||
    "";
  if (!author) {
    const mAuthor = stripTags(html).match(/作\s*者\s*[：:]\s*([^\n\r|/]{1,30})/);
    if (mAuthor) author = mAuthor[1].trim();
  }
  return { title: title || "未命名小说", author };
}

function resolveUrl(baseUrl, href) {
  try {
    return new URL(decodeEntities(href).trim(), baseUrl).toString();
  } catch {
    return "";
  }
}

function extractTocFromHtml(html, baseUrl) {
  const parsedBase = new URL(baseUrl);
  const host = parsedBase.hostname.toLowerCase();
  const { title, author } = extractTitleAndAuthor(html);

  const linkRe = /<a\b[^>]*href=["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  const allLinks = [];
  let match;
  while ((match = linkRe.exec(html)) !== null) {
    const href = match[1].trim();
    if (!href || /^javascript:/i.test(href) || /^mailto:/i.test(href)) continue;
    const absUrl = resolveUrl(baseUrl, href);
    if (!absUrl) continue;
    const text = stripTags(match[2]).replace(/\s+/g, " ").trim();
    if (!text || text.length > 100) continue;
    allLinks.push({ title: text, url: absUrl });
  }

  const chapterTitleLike = (t) =>
    /^(第[零一二三四五六七八九十百千万\d]+[章节回卷集部篇]|Chapter\s*\d+|\d+[\.、\s])/i.test(t) ||
    /(番外|序章|序言|楔子|引子|尾声|后记|完结)/.test(t);

  const isNavNoise = (t) =>
    /^(首页|书架|目录|上一页|下一页|上一章|下一章|返回|登录|注册|搜索|排行|分类|全部|展开|收起|举报|收藏|投票|报错|下载)$/.test(t);

  let candidates = [];

  if (host.includes("ishuku.net")) {
    const bookBase = parsedBase.pathname.replace(/\/+$/, "");
    candidates = allLinks.filter((l) => {
      try {
        const u = new URL(l.url);
        return (
          u.hostname.includes("ishuku.net") &&
          u.pathname.startsWith(bookBase + "/") &&
          u.pathname !== bookBase + "/" &&
          !isNavNoise(l.title)
        );
      } catch {
        return false;
      }
    });
  } else if (host.includes("nana00.com")) {
    const dirMatch = parsedBase.pathname.match(/^(\/xs\d+\/)/i);
    const dirPrefix = dirMatch ? dirMatch[1] : "";
    candidates = allLinks.filter((l) => {
      try {
        const u = new URL(l.url);
        return (
          u.hostname.includes("nana00.com") &&
          (!dirPrefix || u.pathname.startsWith(dirPrefix)) &&
          /\.html?$/i.test(u.pathname) &&
          !isNavNoise(l.title)
        );
      } catch {
        return false;
      }
    });
  } else if (host.includes("52shuku.net")) {
    candidates = allLinks.filter((l) => {
      try {
        const u = new URL(l.url);
        return u.hostname.includes("52shuku.net") && /_\d+\.html?$/i.test(u.pathname) && !isNavNoise(l.title);
      } catch {
        return false;
      }
    });
  } else if (host.includes("69shuba.com") || host.includes("quanben.io") || host.includes("jpxs123.com") || host.includes("fushuw.org")) {
    candidates = allLinks.filter((l) => {
      try {
        const u = new URL(l.url);
        return u.hostname === parsedBase.hostname && /\.html?$/i.test(u.pathname) && (chapterTitleLike(l.title) || !isNavNoise(l.title));
      } catch {
        return false;
      }
    });
  }

  if (candidates.length < 3) {
    const byPattern = allLinks.filter((l) => {
      try {
        const u = new URL(l.url);
        return u.hostname === parsedBase.hostname && chapterTitleLike(l.title) && !isNavNoise(l.title);
      } catch {
        return false;
      }
    });
    if (byPattern.length >= 2) candidates = byPattern;
  }

  if (candidates.length < 2) {
    const baseDir = parsedBase.pathname.endsWith("/")
      ? parsedBase.pathname
      : parsedBase.pathname.slice(0, parsedBase.pathname.lastIndexOf("/") + 1);
    const byDir = allLinks.filter((l) => {
      try {
        const u = new URL(l.url);
        return (
          u.hostname === parsedBase.hostname &&
          u.pathname.startsWith(baseDir) &&
          u.pathname !== parsedBase.pathname &&
          !isNavNoise(l.title) &&
          l.title.length >= 2
        );
      } catch {
        return false;
      }
    });
    if (byDir.length >= 1) candidates = byDir;
  }

  const seen = new Set();
  const chapters = [];
  for (const item of candidates) {
    if (seen.has(item.url)) continue;
    seen.add(item.url);
    chapters.push(item);
  }

  let parentTocUrl = "";
  const mTocLink = allLinks.find((l) => /(目录|返回目录|章节列表|全部章节)/.test(l.title));
  if (mTocLink && mTocLink.url !== baseUrl) parentTocUrl = mTocLink.url;

  return { title, author, chapters, parentTocUrl };
}

function extractBalancedDiv(html, startIndex) {
  const openTagEnd = html.indexOf(">", startIndex);
  if (openTagEnd === -1) return "";
  let depth = 1;
  let pos = openTagEnd + 1;
  const tagRe = /<\/?div\b[^>]*>/gi;
  tagRe.lastIndex = pos;
  let m;
  while ((m = tagRe.exec(html)) !== null) {
    if (m[0].startsWith("</")) depth -= 1;
    else depth += 1;
    if (depth === 0) {
      return html.slice(openTagEnd + 1, m.index);
    }
  }
  return html.slice(openTagEnd + 1, Math.min(html.length, openTagEnd + 120000));
}

function extractChapterContent(html) {
  let title = "";
  const h1 = html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i);
  if (h1) title = stripTags(h1[1]).replace(/\s+/g, " ").trim();

  const containerPatterns = [
    /<div[^>]+id=["'](chaptercontent|content|booktxt|nr1|nr|htmlContent|txt|novelcontent)["'][^>]*>/i,
    /<div[^>]+class=["'][^"']*(txtnav|read-content|chapter-content|book-content|novel-content|article-content|content-body|entry-content|post-content|text_area)[^"']*["'][^>]*>/i,
    /<article\b[^>]*>/i
  ];

  let bestText = "";
  for (const re of containerPatterns) {
    const m = html.match(re);
    if (!m) continue;
    let inner = "";
    if (m[0].toLowerCase().startsWith("<article")) {
      const start = m.index + m[0].length;
      const end = html.indexOf("</article>", start);
      inner = end !== -1 ? html.slice(start, end) : html.slice(start);
    } else {
      inner = extractBalancedDiv(html, m.index);
    }
    const text = cleanChapterText(stripTags(inner));
    if (text.length > bestText.length) bestText = text;
    if (bestText.length >= 200) break;
  }

  if (bestText.length < 100) {
    const pMatches = html.match(/<p\b[^>]*>[\s\S]*?<\/p>/gi) || [];
    const paras = pMatches
      .map((p) => cleanChapterText(stripTags(p)))
      .filter((t) => t.length >= 4 && !isAdLine(t));
    if (paras.length) bestText = paras.join("\n\n");
  }

  return { title, content: bestText };
}

function isAdLine(line) {
  return /(请记住本书首发域名|手机版阅读网址|最新网址|本章未完，请点击下一页|天才一秒记住|笔趣阁|加入书签|推荐票|上一章|下一章|返回目录|广告|求收藏|求月票)/.test(line);
}

function cleanChapterText(raw) {
  const lines = String(raw || "")
    .split("\n")
    .map((l) => l.replace(/[\u00a0\u3000]+/g, " ").trim())
    .filter((l) => l.length > 0 && !isAdLine(l));
  return lines.join("\n\n").trim();
}

export default async (req) => {
  if (req.method !== "POST") {
    return jsonResp(405, { ok: false, error: "Method Not Allowed" });
  }

  const auth = await requireLogin(req);
  if (auth.error) return auth.error;

  let body;
  try {
    body = await req.json();
  } catch {
    return jsonResp(400, { ok: false, error: "请求格式错误" });
  }

  const action = String(body.action || "").trim();
  const url = String(body.url || "").trim();

  if (!url) {
    return jsonResp(400, { ok: false, error: "请粘贴小说目录或章节链接。" });
  }

  try {
    if (action === "toc") {
      let { html, finalUrl } = await fetchHtml(url);
      let result = extractTocFromHtml(html, finalUrl);

      if (result.chapters.length < 3 && result.parentTocUrl) {
        try {
          const tocPage = await fetchHtml(result.parentTocUrl);
          const tocResult = extractTocFromHtml(tocPage.html, tocPage.finalUrl);
          if (tocResult.chapters.length > result.chapters.length) {
            result = tocResult;
            finalUrl = tocPage.finalUrl;
          }
        } catch {
          // 保留原结果
        }
      }

      if (result.chapters.length === 0) {
        return jsonResp(422, {
          ok: false,
          error: "未能从该页面识别出章节列表（可能是站点启用了反爬验证、JS 动态渲染或链接不是目录页）。"
        });
      }

      return jsonResp(200, {
        ok: true,
        sourceUrl: finalUrl,
        title: result.title,
        author: result.author,
        chapters: result.chapters
      });
    }

    if (action === "chapter") {
      const { html, finalUrl } = await fetchHtml(url);
      const { title, content } = extractChapterContent(html);
      if (!content || content.length < 20) {
        return jsonResp(422, {
          ok: false,
          error: "未能提取到正文内容（可能是付费章、反爬拦截或需要 JS 加载）。"
        });
      }
      return jsonResp(200, { ok: true, url: finalUrl, title, content });
    }

    return jsonResp(400, { ok: false, error: "未知操作" });
  } catch (err) {
    return jsonResp(502, {
      ok: false,
      error: String((err && err.message) || err || "抓取失败")
    });
  }
};
