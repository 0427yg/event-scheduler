// イベント開会日程調整アプリ（Cloudflare Workers + D1）
// HTMLページの配信とAPIを1つのWorkerで行う。

const LIMITS = {
  eventName: 100, // 文字
  label: 60, // 文字
  personName: 40, // 文字
  comment: 100, // 候補日ごとのコメントの文字数
  candidates: 30, // 1イベントの候補日数
  responses: 200, // 1イベントの回答者数
  bodyBytes: 32 * 1024,
  recoveryPasswordMin: 8, // 復旧用パスワードの最小文字数
  recoveryPasswordMax: 64, // 復旧用パスワードの最大文字数
};

// イベントは作成から90日で自動削除する（毎日の定期実行で削除。期限切れは即座に「見つかりません」扱い）
const RETENTION_DAYS = 90;
const RETENTION_MS = RETENTION_DAYS * 24 * 60 * 60 * 1000;

// 復旧用パスワード：PBKDF2でハッシュ化し、連続で間違えたら一定時間ロックする
const PBKDF2_ITERATIONS = 20000;
const RECOVERY_MAX_FAILURES = 5;
const RECOVERY_LOCK_MINUTES = 15;

const ANSWER_VALUES = ["○", "△", "×"];

// 紛らわしい文字（l, o, 0, 1）を除いた32文字。256が32で割り切れるため偏りは出ない。
// 記号を含まないので、メールやチャットの自動リンクで末尾が欠けることもない。
const ID_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789";
const EVENT_ID_LENGTH = 26; // 130ビット
const ADMIN_TOKEN_LENGTH = 40; // 200ビット
const ROW_ID_LENGTH = 16; // 80ビット（候補日・回答の内部ID）

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const isApi = url.pathname === "/api" || url.pathname.startsWith("/api/");
    try {
      return isApi ? await handleApi(request, env, url) : handlePage(request, url);
    } catch (err) {
      if (err instanceof HttpError) {
        return json({ error: err.message, code: err.code }, err.status, err.headers);
      }
      console.error(err);
      return json(
        { error: "サーバーでエラーが発生しました。時間をおいて再度お試しください。", code: "internal_error" },
        500,
      );
    }
  },

  // wrangler.toml の [triggers] crons で毎日1回実行し、期限切れのイベントを削除する
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(deleteExpiredEvents(env));
  },
};

// 作成から RETENTION_DAYS 日を過ぎたイベントを削除する。
// 候補日・回答・コメントは外部キーの ON DELETE CASCADE で一緒に消える。
async function deleteExpiredEvents(env) {
  const result = await env.DB.prepare("DELETE FROM events WHERE created_at < ?1")
    .bind(expiryCutoff())
    .run();
  console.log("期限切れイベントを削除しました（候補日・回答を含む " + (result.meta?.changes ?? 0) + " 行）");
}

// これより前に作成されたイベントは期限切れ（ISO 8601 の文字列は辞書順で比較できる）
function expiryCutoff() {
  return new Date(Date.now() - RETENTION_MS).toISOString();
}

function expiresAtOf(createdAt) {
  return new Date(Date.parse(createdAt) + RETENTION_MS).toISOString();
}

function isExpired(event) {
  return event.created_at < expiryCutoff();
}

// ---------------------------------------------------------------------------
// 共通処理
// ---------------------------------------------------------------------------

class HttpError extends Error {
  constructor(status, code, message, headers = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.headers = headers;
  }
}

const badRequest = (message) => new HttpError(400, "invalid_request", message);
const eventNotFound = () =>
  new HttpError(404, "event_not_found", "イベントが見つかりません。URLをご確認ください。");

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...headers,
    },
  });
}

function randomString(length) {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return Array.from(bytes, (b) => ID_ALPHABET[b % ID_ALPHABET.length]).join("");
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function isValidAdminToken(token, storedHash) {
  if (!token) return false;
  const hash = await sha256Hex(token);
  if (hash.length !== storedHash.length) return false;
  let diff = 0;
  for (let i = 0; i < hash.length; i++) {
    diff |= hash.charCodeAt(i) ^ storedHash.charCodeAt(i);
  }
  return diff === 0;
}

function randomHex(bytes) {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

// 復旧用パスワードを PBKDF2-SHA256 でハッシュ化する（16進文字列を返す）
async function hashRecoveryPassword(password, saltHex) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const salt = new Uint8Array(saltHex.match(/../g).map((x) => parseInt(x, 16)));
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    key,
    256,
  );
  return Array.from(new Uint8Array(bits), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// 復旧用パスワードを検証する（空白の整形はしない。前後の空白もパスワードの一部として扱う）
function cleanRecoveryPassword(value) {
  if (typeof value !== "string") throw badRequest("復旧用パスワードを入力してください。");
  const length = [...value].length;
  if (length < LIMITS.recoveryPasswordMin || length > LIMITS.recoveryPasswordMax) {
    throw badRequest(
      `復旧用パスワードは${LIMITS.recoveryPasswordMin}〜${LIMITS.recoveryPasswordMax}文字で入力してください。`,
    );
  }
  return value;
}

async function makeRecoveryHash(password) {
  const salt = randomHex(16);
  return { salt, hash: await hashRecoveryPassword(password, salt) };
}

async function requireAdmin(request, event) {
  if (!(await isValidAdminToken(request.headers.get("X-Admin-Token"), event.admin_token_hash))) {
    throw new HttpError(403, "forbidden", "この操作には正しい管理用URLが必要です。");
  }
}

async function readJsonObject(request) {
  const tooLarge = () => new HttpError(413, "too_large", "送信データが大きすぎます。");
  if (Number(request.headers.get("Content-Length")) > LIMITS.bodyBytes) throw tooLarge();
  const buffer = await request.arrayBuffer();
  if (buffer.byteLength > LIMITS.bodyBytes) throw tooLarge();

  let body;
  try {
    body = JSON.parse(new TextDecoder().decode(buffer));
  } catch {
    throw badRequest("送信データの形式（JSON）が正しくありません。");
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw badRequest("送信データはJSONオブジェクトで指定してください。");
  }
  return body;
}

// 文字列を検証し、前後の空白を除いて連続する空白・改行を1つにまとめる
function cleanText(value, fieldName, maxLength) {
  if (value !== undefined && value !== null && typeof value !== "string") {
    throw badRequest(`${fieldName}は文字列で指定してください。`);
  }
  const text = (value ?? "").normalize("NFC").replace(/\s+/g, " ").trim();
  if (!text) throw badRequest(`${fieldName}を入力してください。`);
  if ([...text].length > maxLength) {
    throw badRequest(`${fieldName}は${maxLength}文字以内で入力してください。`);
  }
  return text;
}

// コメントは任意入力。改行は残し、空欄は空文字として保存する
function cleanComment(value) {
  if (value !== undefined && value !== null && typeof value !== "string") {
    throw badRequest("コメントは文字列で指定してください。");
  }
  const text = (value ?? "")
    .normalize("NFC")
    .replace(/\r\n?/g, "\n")
    .replace(/[^\S\n]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  if ([...text].length > LIMITS.comment) {
    throw badRequest(`コメントは${LIMITS.comment}文字以内で入力してください。`);
  }
  return text;
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

async function handleApi(request, env, url) {
  const { pathname } = url;

  if (pathname === "/api/events") {
    requireMethod(request, "POST");
    return createEvent(request, env, url);
  }

  const match = pathname.match(
    /^\/api\/events\/([a-z0-9]+)(?:\/(responses|decide|recover|recovery-password))?$/,
  );
  if (!match) throw new HttpError(404, "not_found", "指定されたAPIは存在しません。");

  const [, eventId, action] = match;
  if (!action) {
    requireMethod(request, "GET");
    return getEvent(request, env, eventId);
  }
  requireMethod(request, "POST");
  switch (action) {
    case "responses":
      return createResponse(request, env, eventId);
    case "decide":
      return decideEvent(request, env, eventId);
    case "recover":
      return recoverAdminUrl(request, env, eventId, url);
    default:
      return setRecoveryPassword(request, env, eventId);
  }
}

function requireMethod(request, method) {
  if (request.method !== method) {
    throw new HttpError(405, "method_not_allowed", "このメソッドは使用できません。", { Allow: method });
  }
}

// POST /api/events  { name, candidates: [label, ...] }
async function createEvent(request, env, url) {
  const body = await readJsonObject(request);
  const name = cleanText(body.name, "イベント名", LIMITS.eventName);
  // 復旧用パスワードは任意。設定すると、管理用URLを失くしても再発行できる
  const hasRecovery = body.recoveryPassword !== undefined && body.recoveryPassword !== null && body.recoveryPassword !== "";
  const recovery = hasRecovery ? await makeRecoveryHash(cleanRecoveryPassword(body.recoveryPassword)) : null;

  if (!Array.isArray(body.candidates) || body.candidates.length === 0) {
    throw badRequest("候補日を1つ以上入力してください。");
  }
  if (body.candidates.length > LIMITS.candidates) {
    throw badRequest(`候補日は${LIMITS.candidates}個以内にしてください。`);
  }
  const labels = body.candidates.map((label) => cleanText(label, "候補日", LIMITS.label));
  // 候補日はカレンダー選択のみ。「12/20(日)」または「12/20(日) 19:00〜」（時刻は時間単位）
  const labelPattern = /^(1[0-2]|[1-9])\/(3[01]|[12][0-9]|[1-9])\([日月火水木金土]\)( (2[0-3]|1[0-9]|[0-9]):00〜)?$/;
  if (labels.some((label) => !labelPattern.test(label))) {
    throw badRequest("候補日はカレンダーから選んだ日付（時刻は時間単位）で指定してください。");
  }
  if (new Set(labels).size !== labels.length) {
    throw badRequest("同じ候補日が重複しています。");
  }

  const id = randomString(EVENT_ID_LENGTH);
  const adminToken = randomString(ADMIN_TOKEN_LENGTH);
  const candidates = labels.map((label) => ({ id: randomString(ROW_ID_LENGTH), label }));
  const createdAt = new Date().toISOString();

  // 複数行は json_each でまとめて挿入し、D1のクエリ数・バインド数の上限を避ける。
  // batch は1つのトランザクションとして実行される。
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO events (id, name, admin_token_hash, created_at, recovery_salt, recovery_hash)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
    ).bind(
      id,
      name,
      await sha256Hex(adminToken),
      createdAt,
      recovery ? recovery.salt : null,
      recovery ? recovery.hash : null,
    ),
    env.DB.prepare(
      `INSERT INTO candidates (id, event_id, label, sort_order)
       SELECT json_extract(value, '$.id'), ?1, json_extract(value, '$.label'), key
       FROM json_each(?2)`,
    ).bind(id, JSON.stringify(candidates)),
  ]);

  const participantUrl = `${url.origin}/e/${id}`;
  return json(
    {
      id,
      name,
      adminToken,
      participantUrl,
      adminUrl: `${participantUrl}?admin=${adminToken}`,
      createdAt,
      expiresAt: expiresAtOf(createdAt),
      hasRecoveryPassword: Boolean(recovery),
    },
    201,
  );
}

// GET /api/events/:id  （X-Admin-Token ヘッダーがあれば isAdmin を判定）
async function getEvent(request, env, eventId) {
  const [eventResult, candidateResult, responseResult, answerResult] = await env.DB.batch([
    env.DB.prepare("SELECT * FROM events WHERE id = ?1").bind(eventId),
    env.DB.prepare(
      "SELECT id, label FROM candidates WHERE event_id = ?1 ORDER BY sort_order",
    ).bind(eventId),
    env.DB.prepare(
      "SELECT id, name FROM responses WHERE event_id = ?1 ORDER BY created_at, id",
    ).bind(eventId),
    env.DB.prepare(
      `SELECT a.response_id, a.candidate_id, a.value, a.comment
       FROM responses r JOIN answers a ON a.response_id = r.id
       WHERE r.event_id = ?1`,
    ).bind(eventId),
  ]);

  const event = eventResult.results[0];
  if (!event || isExpired(event)) throw eventNotFound();
  const isAdmin = await isValidAdminToken(request.headers.get("X-Admin-Token"), event.admin_token_hash);

  const counts = new Map(
    candidateResult.results.map((c) => [c.id, { "○": 0, "△": 0, "×": 0 }]),
  );
  const answersByResponse = new Map(responseResult.results.map((r) => [r.id, {}]));
  const commentsByResponse = new Map(responseResult.results.map((r) => [r.id, {}]));
  for (const a of answerResult.results) {
    answersByResponse.get(a.response_id)[a.candidate_id] = a.value;
    if (a.comment) commentsByResponse.get(a.response_id)[a.candidate_id] = a.comment;
    counts.get(a.candidate_id)[a.value]++;
  }
  const maxYes = Math.max(0, ...Array.from(counts.values(), (c) => c["○"]));

  return json({
    id: event.id,
    name: event.name,
    createdAt: event.created_at,
    expiresAt: expiresAtOf(event.created_at),
    decidedCandidateId: event.decided_candidate_id,
    isAdmin,
    // 復旧用パスワードの設定有無は開催者にだけ返す
    hasRecoveryPassword: isAdmin ? Boolean(event.recovery_hash) : undefined,
    candidates: candidateResult.results.map((c) => {
      const count = counts.get(c.id);
      return {
        id: c.id,
        label: c.label,
        yes: count["○"],
        maybe: count["△"],
        no: count["×"],
        isBest: maxYes > 0 && count["○"] === maxYes,
      };
    }),
    responses: responseResult.results.map((r) => ({
      id: r.id,
      name: r.name,
      answers: answersByResponse.get(r.id),
      comments: commentsByResponse.get(r.id),
    })),
  });
}

// POST /api/events/:id/responses  { name, answers: { 候補日ID: "○"|"△"|"×" }, comments?: { 候補日ID: "コメント" }, overwrite?: true }
// コメントは候補日ごと（任意）。同じ名前で overwrite: true を送ると既存の回答を上書きする（名前クリックでの編集用）。
async function createResponse(request, env, eventId) {
  const body = await readJsonObject(request);

  const [eventResult, candidateResult] = await env.DB.batch([
    env.DB.prepare("SELECT id, created_at FROM events WHERE id = ?1").bind(eventId),
    env.DB.prepare("SELECT id FROM candidates WHERE event_id = ?1").bind(eventId),
  ]);
  if (!eventResult.results[0] || isExpired(eventResult.results[0])) throw eventNotFound();

  const name = cleanText(body.name, "お名前", LIMITS.personName);
  const { answers } = body;
  if (answers === null || typeof answers !== "object" || Array.isArray(answers)) {
    throw badRequest("候補日ごとの回答を指定してください。");
  }
  const candidateIds = new Set(candidateResult.results.map((c) => c.id));
  const entries = Object.entries(answers);
  for (const [candidateId, value] of entries) {
    if (!candidateIds.has(candidateId)) throw badRequest("存在しない候補日が指定されています。");
    if (!ANSWER_VALUES.includes(value)) {
      throw badRequest("回答は「○」「△」「×」のいずれかで指定してください。");
    }
  }
  if (entries.length !== candidateIds.size) {
    throw badRequest("すべての候補日に○・△・×で回答してください。");
  }
  const rawComments = body.comments ?? {};
  if (rawComments === null || typeof rawComments !== "object" || Array.isArray(rawComments)) {
    throw badRequest("コメントは候補日ごとに指定してください。");
  }
  const comments = {};
  for (const [candidateId, value] of Object.entries(rawComments)) {
    if (!candidateIds.has(candidateId)) throw badRequest("存在しない候補日が指定されています。");
    const text = cleanComment(value);
    if (text) comments[candidateId] = text;
  }

  const duplicateName = () =>
    new HttpError(409, "duplicate_name", `「${name}」さんの回答はすでに登録されています。`);
  const existing = await env.DB.prepare("SELECT id FROM responses WHERE event_id = ?1 AND name = ?2")
    .bind(eventId, name)
    .first();
  if (existing && body.overwrite !== true) throw duplicateName();

  const responseId = existing ? existing.id : randomString(ROW_ID_LENGTH);
  const statements = [];
  if (existing) {
    statements.push(env.DB.prepare("DELETE FROM answers WHERE response_id = ?1").bind(responseId));
  } else {
    const { count } = await env.DB.prepare(
      "SELECT COUNT(*) AS count FROM responses WHERE event_id = ?1",
    )
      .bind(eventId)
      .first();
    if (count >= LIMITS.responses) {
      throw new HttpError(
        409,
        "too_many_responses",
        `回答者数が上限（${LIMITS.responses}人）に達しています。`,
      );
    }
    statements.push(
      env.DB.prepare(
        "INSERT INTO responses (id, event_id, name, created_at) VALUES (?1, ?2, ?3, ?4)",
      ).bind(responseId, eventId, name, new Date().toISOString()),
    );
  }
  const answerRows = entries.map(([candidateId, value]) => ({
    candidateId,
    value,
    comment: comments[candidateId] ?? "",
  }));
  statements.push(
    env.DB.prepare(
      `INSERT INTO answers (response_id, candidate_id, value, comment)
       SELECT ?1, json_extract(value, '$.candidateId'), json_extract(value, '$.value'),
              json_extract(value, '$.comment')
       FROM json_each(?2)`,
    ).bind(responseId, JSON.stringify(answerRows)),
  );

  try {
    await env.DB.batch(statements);
  } catch (err) {
    // 同じ名前がほぼ同時に送信された場合は、一意制約で検出する
    if (!existing && /UNIQUE constraint failed: responses/.test(String(err))) throw duplicateName();
    throw err;
  }
  return json({ id: responseId, name, updated: Boolean(existing) }, existing ? 200 : 201);
}

// POST /api/events/:id/decide  { candidateId: "..." | null }  要 X-Admin-Token ヘッダー
async function decideEvent(request, env, eventId) {
  const event = await env.DB.prepare("SELECT admin_token_hash, created_at FROM events WHERE id = ?1")
    .bind(eventId)
    .first();
  if (!event || isExpired(event)) throw eventNotFound();
  await requireAdmin(request, event);

  const { candidateId } = await readJsonObject(request);
  if (candidateId !== null) {
    if (typeof candidateId !== "string" || !candidateId) {
      throw badRequest("確定する候補日を指定してください（解除する場合は null）。");
    }
    const candidate = await env.DB.prepare(
      "SELECT id FROM candidates WHERE id = ?1 AND event_id = ?2",
    )
      .bind(candidateId, eventId)
      .first();
    if (!candidate) throw badRequest("存在しない候補日が指定されています。");
  }

  await env.DB.prepare("UPDATE events SET decided_candidate_id = ?1 WHERE id = ?2")
    .bind(candidateId, eventId)
    .run();
  return json({ decidedCandidateId: candidateId });
}

// POST /api/events/:id/recover  { password }
// 復旧用パスワードが正しければ管理トークンを作り直し、新しい管理用URLを返す（古い管理用URLは無効になる）。
async function recoverAdminUrl(request, env, eventId, url) {
  const { password } = await readJsonObject(request);
  const event = await env.DB.prepare(
    `SELECT created_at, recovery_salt, recovery_hash, recovery_failures, recovery_locked_until
     FROM events WHERE id = ?1`,
  )
    .bind(eventId)
    .first();
  if (!event || isExpired(event)) throw eventNotFound();
  if (!event.recovery_hash) {
    throw new HttpError(
      400,
      "no_recovery_password",
      "このイベントには復旧用パスワードが設定されていないため、管理用URLを再発行できません。",
    );
  }
  const now = new Date();
  if (event.recovery_locked_until && event.recovery_locked_until > now.toISOString()) {
    throw new HttpError(
      429,
      "locked",
      `パスワードを${RECOVERY_MAX_FAILURES}回間違えたため、一時的にロックしています。${RECOVERY_LOCK_MINUTES}分ほど待ってから再度お試しください。`,
    );
  }
  if (typeof password !== "string" || !password) {
    throw badRequest("復旧用パスワードを入力してください。");
  }
  if ([...password].length > LIMITS.recoveryPasswordMax) {
    throw badRequest("復旧用パスワードが正しくありません。");
  }

  const hash = await hashRecoveryPassword(password, event.recovery_salt);
  if (!timingSafeEqualHex(hash, event.recovery_hash)) {
    // 失敗回数を数え、上限に達したらロックして回数をリセットする
    const lockUntil = new Date(now.getTime() + RECOVERY_LOCK_MINUTES * 60 * 1000).toISOString();
    await env.DB.prepare(
      `UPDATE events SET
         recovery_locked_until = CASE WHEN recovery_failures + 1 >= ?2 THEN ?3 ELSE recovery_locked_until END,
         recovery_failures = CASE WHEN recovery_failures + 1 >= ?2 THEN 0 ELSE recovery_failures + 1 END
       WHERE id = ?1`,
    )
      .bind(eventId, RECOVERY_MAX_FAILURES, lockUntil)
      .run();
    throw new HttpError(403, "wrong_password", "復旧用パスワードが正しくありません。");
  }

  const adminToken = randomString(ADMIN_TOKEN_LENGTH);
  await env.DB.prepare(
    `UPDATE events SET admin_token_hash = ?2, recovery_failures = 0, recovery_locked_until = NULL
     WHERE id = ?1`,
  )
    .bind(eventId, await sha256Hex(adminToken))
    .run();
  const participantUrl = `${url.origin}/e/${eventId}`;
  return json({ adminToken, adminUrl: `${participantUrl}?admin=${adminToken}` });
}

// POST /api/events/:id/recovery-password  { password }  要 X-Admin-Token ヘッダー
// 復旧用パスワードを設定・変更する（作成時に設定しなかったイベントも、あとから設定できる）。
async function setRecoveryPassword(request, env, eventId) {
  const event = await env.DB.prepare("SELECT admin_token_hash, created_at FROM events WHERE id = ?1")
    .bind(eventId)
    .first();
  if (!event || isExpired(event)) throw eventNotFound();
  await requireAdmin(request, event);

  const { password } = await readJsonObject(request);
  const { salt, hash } = await makeRecoveryHash(cleanRecoveryPassword(password));
  await env.DB.prepare(
    `UPDATE events SET recovery_salt = ?2, recovery_hash = ?3, recovery_failures = 0, recovery_locked_until = NULL
     WHERE id = ?1`,
  )
    .bind(eventId, salt, hash)
    .run();
  return json({ hasRecoveryPassword: true });
}

// ---------------------------------------------------------------------------
// ページ配信
// ---------------------------------------------------------------------------

function handlePage(request, url) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    throw new HttpError(405, "method_not_allowed", "このメソッドは使用できません。", {
      Allow: "GET, HEAD",
    });
  }
  let response;
  if (url.pathname === "/") {
    response = htmlPage(HOME_BODY, HOME_JS);
  } else if (/^\/e\/[a-z0-9]+$/.test(url.pathname)) {
    response = htmlPage(EVENT_BODY, EVENT_JS);
  } else {
    response = htmlPage(NOT_FOUND_BODY, "", 404);
  }
  return request.method === "HEAD" ? new Response(null, response) : response;
}

// HTMLにはユーザー入力を一切埋め込まない（表示はすべてフロント側の textContent で行う）
function htmlPage(body, script, status = 200) {
  const nonce = randomString(24);
  const html = `<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>イベント日程調整</title>
<link rel="icon" href="data:,">
<style nonce="${nonce}">${CSS}</style>
</head>
<body>
<header class="site-header"><a href="/">📅 イベント日程調整</a></header>
<main>${body}</main>
<div id="toast" role="status" aria-live="polite"></div>
${script ? `<script nonce="${nonce}">${COMMON_JS}${script}</script>` : ""}
</body>
</html>`;
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": [
        "default-src 'none'",
        `script-src 'nonce-${nonce}'`,
        `style-src 'nonce-${nonce}'`,
        "img-src data:",
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
      ].join("; "),
      // 管理トークンを含むURLが外部に漏れないようにする
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "X-Robots-Tag": "noindex, nofollow",
    },
  });
}

const CSS = `
:root {
  color-scheme: light;
  --bg: #f4f6fa; --card: #fff; --text: #1f2937; --muted: #5b6575; --line: #d9dfe8;
  --primary: #2456c7; --primary-dark: #1c45a1; --danger: #b42318;
  --yes: #15803d; --maybe: #a15c00; --no: #b42318; --best: #fff3c4; --decided: #dcfce7;
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body {
  margin: 0; background: var(--bg); color: var(--text); line-height: 1.6;
  font-family: system-ui, -apple-system, "Hiragino Sans", "Noto Sans JP", "Yu Gothic UI", Meiryo, sans-serif;
}
.site-header { background: var(--primary); padding: 12px 16px; }
.site-header a { color: #fff; font-weight: 700; text-decoration: none; }
main { max-width: 760px; margin: 0 auto; padding: 16px 12px 80px; }
h1 { font-size: 1.4rem; line-height: 1.4; margin: 8px 4px 16px; overflow-wrap: anywhere; }
h2 { font-size: 1.1rem; margin: 0 0 12px; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 16px; margin-bottom: 16px; }
.hint { color: var(--muted); font-size: .88rem; margin: 4px 0 12px; }
.field-label { display: block; font-weight: 700; margin-bottom: 4px; }
input[type=text], input[type=password], input[type=date], select, textarea {
  width: 100%; min-width: 0; min-height: 44px; padding: 8px 12px; font: inherit; font-size: 16px;
  border: 1px solid #8f9bad; border-radius: 8px; background: #fff; color: inherit;
}
textarea { min-height: 72px; resize: vertical; }
input[readonly] { background: #eef2f8; }
.answer-comment { margin-top: 8px; }
.answer-comment input { min-height: 40px; font-size: .92rem; }
.candidate-item {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  border: 1px solid var(--line); border-radius: 8px; padding: 6px 6px 6px 14px; margin-bottom: 8px; font-weight: 700;
}
.candidate-item button { min-height: 36px; padding: 4px 12px; }
td .cell-comment { display: block; margin-top: 2px; font-size: .78rem; font-weight: 400; color: var(--muted); white-space: pre-wrap; overflow-wrap: anywhere; }
.edit-actions { display: flex; gap: 8px; margin-top: 8px; }
.edit-actions > button { flex: 1; }
#event-name { margin-bottom: 20px; }
button {
  min-height: 44px; padding: 8px 16px; font: inherit; font-weight: 700; cursor: pointer;
  border: 1px solid var(--primary); border-radius: 8px; background: #fff; color: var(--primary);
}
button:hover { background: #eef3ff; }
button:disabled { opacity: .55; cursor: default; }
button.primary { background: var(--primary); color: #fff; }
button.primary:hover { background: var(--primary-dark); }
button.danger { border-color: var(--danger); color: var(--danger); }
button.danger:hover { background: #fef2f1; }
button.wide { width: 100%; min-height: 50px; }
:focus-visible { outline: 3px solid #8fb0ff; outline-offset: 2px; }
.row { display: flex; gap: 8px; align-items: center; margin-bottom: 8px; }
.row > input { flex: 1; }
.row > button { flex: none; }
.picker { background: #f7f9fd; border: 1px dashed var(--line); border-radius: 8px; padding: 12px; margin: 12px 0; }
.picker .row { flex-wrap: wrap; margin: 0; }
.picker .row > input { flex: 1 1 130px; }
.error { color: var(--danger); font-weight: 700; margin: 12px 0; overflow-wrap: anywhere; }
.error:empty { display: none; }
.notice { background: #fff7e6; border: 1px solid #f0c36d; border-radius: 8px; padding: 10px 12px; margin: 8px 0 12px; font-size: .92rem; }
.banner { background: var(--decided); border: 2px solid var(--yes); border-radius: 12px; padding: 16px; margin-bottom: 16px; text-align: center; }
.banner .label { color: var(--yes); font-weight: 700; }
.banner .date { font-size: 1.6rem; font-weight: 800; line-height: 1.4; overflow-wrap: anywhere; }
.answer { border: 0; border-top: 1px solid var(--line); margin: 0; padding: 12px 0; min-width: 0; }
.answer legend { float: left; width: 100%; font-weight: 700; padding: 0; margin-bottom: 8px; overflow-wrap: anywhere; }
.choices { clear: both; display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }
.choice { position: relative; }
.choice input { position: absolute; inset: 0; width: 100%; height: 100%; margin: 0; opacity: 0; cursor: pointer; }
.choice span {
  display: flex; align-items: center; justify-content: center; gap: 6px; min-height: 48px;
  border: 1px solid #8f9bad; border-radius: 8px; font-size: .85rem;
}
.choice b { font-size: 1.3rem; line-height: 1; }
.choice input:focus-visible + span { outline: 3px solid #8fb0ff; outline-offset: 2px; }
.choice.yes input:checked + span { background: var(--yes); border-color: var(--yes); color: #fff; }
.choice.maybe input:checked + span { background: var(--maybe); border-color: var(--maybe); color: #fff; }
.choice.no input:checked + span { background: var(--no); border-color: var(--no); color: #fff; }
.table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; }
table { border-collapse: separate; border-spacing: 0; width: 100%; font-size: .92rem; }
th, td { padding: 8px 10px; text-align: center; border-bottom: 1px solid var(--line); background: #fff; }
tbody tr:last-child > * { border-bottom: 0; }
thead th { background: #eef2f8; vertical-align: bottom; white-space: nowrap; }
thead th.person { min-width: 64px; max-width: 120px; white-space: normal; overflow-wrap: anywhere; font-weight: 600; }
button.person-name {
  min-height: 0; padding: 2px 4px; border: 0; border-radius: 4px; background: none;
  color: var(--primary); font-weight: 700; text-decoration: underline; overflow-wrap: anywhere;
}
button.person-name:hover { background: #eef3ff; }
th.date { position: sticky; left: 0; z-index: 1; text-align: left; min-width: 120px; max-width: 170px; overflow-wrap: anywhere; border-right: 1px solid var(--line); }
tr.best > * { background: var(--best); }
tr.decided > * { background: var(--decided); }
td.total { font-weight: 800; white-space: nowrap; }
.v-yes { color: var(--yes); font-weight: 800; }
.v-maybe { color: var(--maybe); font-weight: 800; }
.v-no { color: var(--no); font-weight: 800; }
.badge { display: inline-block; font-size: .72rem; font-weight: 700; border-radius: 999px; padding: 1px 8px; margin: 2px 4px 0 0; color: #fff; background: #8a5a00; }
.badge.fixed { background: var(--yes); }
.section-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 12px; }
.section-head h2 { margin: 0; }
.decide-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; border-top: 1px solid var(--line); padding: 10px 0; }
.decide-row .info { min-width: 0; overflow-wrap: anywhere; }
.decide-row button { flex: none; }
.admin { border: 2px solid var(--primary); }
.my-event { display: flex; align-items: center; justify-content: space-between; gap: 8px; border-top: 1px solid var(--line); padding: 10px 0; }
.my-event .info { min-width: 0; overflow-wrap: anywhere; }
.my-event .info a { font-weight: 700; }
.my-event .meta { display: block; color: var(--muted); font-size: .82rem; }
.my-event button { flex: none; min-height: 36px; padding: 4px 12px; }
.expiry { color: var(--muted); font-size: .88rem; margin: -8px 4px 16px; }
details.recover summary { cursor: pointer; font-weight: 700; color: var(--primary); }
details.recover[open] summary { margin-bottom: 12px; }
#toast {
  position: fixed; left: 50%; bottom: 24px; transform: translateX(-50%); max-width: calc(100% - 32px);
  background: #1f2937; color: #fff; padding: 10px 18px; border-radius: 8px; opacity: 0; pointer-events: none; transition: opacity .2s;
}
#toast.show { opacity: 1; }
`;

const HOME_BODY = `
<div id="create-view">
  <h1>イベントの開会日を、みんなで決めよう</h1>
  <section id="my-events" class="card" hidden>
    <h2>作成したイベント（この端末）</h2>
    <p class="hint">この端末のブラウザで作成・管理したイベントです。管理用URLを失くしても、ここから開けます。イベントは作成から${RETENTION_DAYS}日で自動削除されます。</p>
    <div id="my-event-list"></div>
  </section>
  <form id="create-form" class="card" novalidate>
    <label class="field-label" for="event-name">イベント名</label>
    <input type="text" id="event-name" maxlength="${LIMITS.eventName}" placeholder="例：忘年会" autocomplete="off">
    <span class="field-label" id="candidates-title">候補日</span>
    <p class="hint">カレンダーから日付を選んで追加してください。時刻は時間単位で選べます（省略可、最大${LIMITS.candidates}個）。</p>
    <div class="picker">
      <div class="row">
        <input type="date" id="pick-date" aria-label="日付">
        <select id="pick-hour" aria-label="開始時刻"></select>
        <button type="button" id="pick-add">候補日を追加</button>
      </div>
    </div>
    <div id="candidate-list" role="group" aria-labelledby="candidates-title"></div>
    <label class="field-label" for="recovery-password">復旧用パスワード（任意）</label>
    <input type="password" id="recovery-password" maxlength="${LIMITS.recoveryPasswordMax}" autocomplete="new-password" placeholder="${LIMITS.recoveryPasswordMin}文字以上">
    <p class="hint">設定しておくと、管理用URLを失くしても別の端末からパスワードで再発行できます。参加者には教えないでください。</p>
    <p class="error" id="create-error" role="alert"></p>
    <button type="submit" class="primary wide" id="create-submit">イベントを作成して保存</button>
  </form>
</div>
<div id="done-view" hidden>
  <h1 tabindex="-1" id="done-title">イベントを作成しました</h1>
  <section class="card">
    <h2>参加者用URL</h2>
    <p class="hint">このURLを参加者に送ってください。開くだけで回答できます。</p>
    <div id="participant-url"></div>
  </section>
  <section class="card admin">
    <h2>🔑 管理用URL（開催者だけが保管）</h2>
    <p class="notice">開会日の確定・変更・解除に使います。<strong>参加者には共有しないでください。</strong>この画面を閉じる前に控えておいてください。</p>
    <div id="admin-url"></div>
    <p class="hint">管理用URLはこの端末のブラウザにも保存しました（トップページの「作成したイベント」から開けます）。<span id="recovery-note"></span></p>
  </section>
  <p class="expiry" id="done-expiry"></p>
</div>
<noscript><p class="card">このアプリを使うにはJavaScriptを有効にしてください。</p></noscript>`;

const EVENT_BODY = `
<p id="loading">読み込み中…</p>
<div id="load-error" class="card" hidden>
  <p class="error" id="load-error-text" role="alert"></p>
  <button type="button" id="retry">再読み込み</button>
</div>
<div id="event-view" hidden>
  <h1 id="event-title"></h1>
  <p class="expiry" id="event-expiry"></p>
  <p id="admin-warning" class="notice" hidden>管理用URLのトークンが正しくないため、参加者として表示しています。管理用URLを再発行した場合、古いURLは使えません。開会日を確定するには、最新の管理用URLを開いてください。</p>
  <div id="decided"></div>
  <div id="admin-panel"></div>
  <form id="answer-form" class="card" novalidate>
    <h2 id="answer-title">出欠を回答する</h2>
    <label class="field-label" for="person-name">お名前</label>
    <input type="text" id="person-name" maxlength="${LIMITS.personName}" placeholder="例：山田" autocomplete="name">
    <p class="hint" id="edit-hint" hidden>登録済みの内容を編集中です。名前は変更できません。</p>
    <p class="hint">○：参加できる　△：調整すれば可　×：参加できない</p>
    <div id="answer-list"></div>
    <p class="error" id="answer-error" role="alert"></p>
    <button type="submit" class="primary wide" id="answer-submit">回答を送信</button>
    <div class="edit-actions" id="edit-actions" hidden>
      <button type="button" id="edit-cancel">編集をやめる</button>
    </div>
  </form>
  <section class="card">
    <div class="section-head">
      <h2>集計結果</h2>
      <button type="button" id="refresh">最新に更新</button>
    </div>
    <div id="results"></div>
  </section>
  <section class="card" id="recover-section" hidden>
    <details class="recover">
      <summary>開催者の方へ：管理用URLを失くした場合</summary>
      <form id="recover-form" novalidate>
        <p class="hint">イベント作成時（または開催者メニュー）で設定した復旧用パスワードを入力すると、管理用URLを再発行します。再発行すると、これまでの管理用URLは使えなくなります。</p>
        <label class="field-label" for="recover-password">復旧用パスワード</label>
        <input type="password" id="recover-password" maxlength="${LIMITS.recoveryPasswordMax}" autocomplete="current-password">
        <p class="error" id="recover-error" role="alert"></p>
        <button type="submit" class="wide" id="recover-submit">管理用URLを再発行</button>
      </form>
    </details>
  </section>
</div>
<noscript><p class="card">このアプリを使うにはJavaScriptを有効にしてください。</p></noscript>`;

const NOT_FOUND_BODY = `
<h1>ページが見つかりません</h1>
<div class="card"><p>URLをご確認ください。</p><a href="/">トップページへ</a></div>`;

// 以下はブラウザで動くスクリプト。String.raw 内のため、バッククォートと「ドル記号＋波かっこ」は使わないこと。
const COMMON_JS = String.raw`
"use strict";
const $ = (id) => document.getElementById(id);

// 要素を作る。文字列はテキストノードになるため、HTMLとして解釈されることはない。
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (value === true) el.setAttribute(key, "");
    else if (value !== false && value != null) el.setAttribute(key, value);
  }
  el.append(...children.filter((c) => c != null && c !== false));
  return el;
}

async function api(path, options) {
  let res;
  try {
    res = await fetch(path, options);
  } catch {
    throw new Error("通信に失敗しました。接続を確認して、もう一度お試しください。");
  }
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    const err = new Error((data && data.error) || "エラーが発生しました。時間をおいて再度お試しください。");
    err.code = data && data.code;
    throw err;
  }
  return data;
}

function postJson(path, body, headers) {
  return api(path, {
    method: "POST",
    headers: Object.assign({ "Content-Type": "application/json" }, headers),
    body: JSON.stringify(body),
  });
}

let toastTimer;
function toast(message) {
  $("toast").textContent = message;
  $("toast").classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $("toast").classList.remove("show"), 2800);
}

// 作成・管理したイベントを、この端末のブラウザ（localStorage）に保存する
const MY_EVENTS_KEY = "event-scheduler:my-events";

function loadMyEvents() {
  try {
    const list = JSON.parse(localStorage.getItem(MY_EVENTS_KEY) || "[]");
    if (!Array.isArray(list)) return [];
    const now = new Date().toISOString();
    return list.filter((e) => e && e.id && e.adminToken && (!e.expiresAt || e.expiresAt > now));
  } catch {
    return [];
  }
}

function writeMyEvents(list) {
  try {
    localStorage.setItem(MY_EVENTS_KEY, JSON.stringify(list));
    return true;
  } catch {
    return false; // プライベートブラウズなどで保存できない場合
  }
}

function saveMyEvent(entry) {
  const list = loadMyEvents().filter((e) => e.id !== entry.id);
  list.unshift(entry);
  return writeMyEvents(list);
}

function removeMyEvent(id) {
  writeMyEvents(loadMyEvents().filter((e) => e.id !== id));
}

function formatDate(iso) {
  const d = new Date(iso);
  return d.getFullYear() + "/" + (d.getMonth() + 1) + "/" + d.getDate();
}

function urlBox(url, label) {
  const input = h("input", { type: "text", readonly: true, value: url, "aria-label": label });
  input.addEventListener("focus", () => input.select());
  const button = h("button", { type: "button", onclick: async () => {
    let ok = false;
    try {
      await navigator.clipboard.writeText(url);
      ok = true;
    } catch {
      input.focus();
      input.select();
      try { ok = document.execCommand("copy"); } catch {}
    }
    toast(ok ? label + "をコピーしました" : "コピーできませんでした。URLを選択してコピーしてください。");
  } }, "コピー");
  return h("div", { class: "row" }, input, button);
}
`;

const HOME_JS = `
const MAX_CANDIDATES = ${LIMITS.candidates};
const RECOVERY_MIN = ${LIMITS.recoveryPasswordMin};
` + String.raw`
const list = $("candidate-list");
const chosen = []; // 追加済みの候補日ラベル（カレンダー選択のみ）

// 時刻は時間単位のみ。「時刻なし」＋0時〜23時
const hourSelect = $("pick-hour");
hourSelect.append(h("option", { value: "" }, "時刻なし"));
for (let hour = 0; hour < 24; hour++) {
  hourSelect.append(h("option", { value: String(hour) }, hour + ":00〜"));
}

function renderCandidates() {
  list.replaceChildren(...chosen.map((label, i) =>
    h("div", { class: "candidate-item" },
      h("span", null, label),
      h("button", {
        type: "button",
        class: "danger",
        "aria-label": label + "を削除",
        onclick: () => { chosen.splice(i, 1); renderCandidates(); },
      }, "削除"))));
  $("pick-add").disabled = chosen.length >= MAX_CANDIDATES;
}

$("pick-add").addEventListener("click", () => {
  const date = $("pick-date").value;
  if (!date) {
    toast("日付を選んでください");
    $("pick-date").focus();
    return;
  }
  if (chosen.length >= MAX_CANDIDATES) {
    toast("候補日は" + MAX_CANDIDATES + "個までです");
    return;
  }
  const [y, m, d] = date.split("-").map(Number);
  const weekday = "日月火水木金土"[new Date(y, m - 1, d).getDay()];
  const hour = hourSelect.value;
  const label = m + "/" + d + "(" + weekday + ")" + (hour === "" ? "" : " " + hour + ":00〜");
  if (chosen.includes(label)) {
    toast("同じ候補日がすでにあります");
    return;
  }
  chosen.push(label);
  renderCandidates();
  toast(label + " を追加しました");
});

function renderMyEvents() {
  const events = loadMyEvents();
  $("my-events").hidden = events.length === 0;
  $("my-event-list").replaceChildren(...events.map((ev) =>
    h("div", { class: "my-event" },
      h("div", { class: "info" },
        h("a", { href: "/e/" + ev.id + "?admin=" + ev.adminToken }, ev.name),
        h("span", { class: "meta" },
          "作成 " + formatDate(ev.createdAt) + "　自動削除 " + formatDate(ev.expiresAt))),
      h("button", {
        type: "button",
        class: "danger",
        "aria-label": ev.name + "を一覧から外す",
        onclick: () => {
          if (!confirm("「" + ev.name + "」をこの一覧から外しますか？\nイベント自体は削除されません。管理用URLを控えていない場合、復旧用パスワードがないと管理できなくなります。")) return;
          removeMyEvent(ev.id);
          renderMyEvents();
        },
      }, "一覧から外す"))));
}
renderMyEvents();

$("create-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const error = $("create-error");
  const submit = $("create-submit");
  error.textContent = "";
  const name = $("event-name").value.trim();
  const recoveryPassword = $("recovery-password").value;
  const candidates = chosen.slice();
  if (!name) {
    error.textContent = "イベント名を入力してください。";
    $("event-name").focus();
    return;
  }
  if (!candidates.length) {
    error.textContent = "候補日を1つ以上追加してください。";
    $("pick-date").focus();
    return;
  }
  if (recoveryPassword && recoveryPassword.length < RECOVERY_MIN) {
    error.textContent = "復旧用パスワードは" + RECOVERY_MIN + "文字以上にしてください（不要なら空欄のまま）。";
    $("recovery-password").focus();
    return;
  }
  submit.disabled = true;
  try {
    const result = await postJson("/api/events", { name, candidates, recoveryPassword: recoveryPassword || undefined });
    saveMyEvent({
      id: result.id,
      name: result.name,
      adminToken: result.adminToken,
      createdAt: result.createdAt,
      expiresAt: result.expiresAt,
    });
    $("recovery-note").textContent = result.hasRecoveryPassword
      ? "復旧用パスワードを設定したので、別の端末からも再発行できます。"
      : "復旧用パスワードは未設定です。あとから開催者メニューで設定できます。";
    $("done-expiry").textContent = "このイベントは " + formatDate(result.expiresAt) + " に自動削除されます（作成から90日）。";
    $("participant-url").replaceChildren(
      urlBox(result.participantUrl, "参加者用URL"),
      h("a", { href: result.participantUrl, target: "_blank", rel: "noopener" }, "参加者用ページを開く"));
    $("admin-url").replaceChildren(
      urlBox(result.adminUrl, "管理用URL"),
      h("a", { href: result.adminUrl, target: "_blank", rel: "noopener" }, "管理用ページを開く"));
    $("create-view").hidden = true;
    $("done-view").hidden = false;
    window.scrollTo(0, 0);
    $("done-title").focus();
  } catch (err) {
    error.textContent = err.message;
  } finally {
    submit.disabled = false;
  }
});

`;

const EVENT_JS = `const MAX_COMMENT = ${LIMITS.comment};
const RECOVERY_MIN = ${LIMITS.recoveryPasswordMin};
` + String.raw`
const CHOICES = [
  { value: "○", cls: "yes", text: "参加" },
  { value: "△", cls: "maybe", text: "調整" },
  { value: "×", cls: "no", text: "不可" },
];
const eventId = location.pathname.split("/")[2];
const adminToken = new URLSearchParams(location.search).get("admin");
const apiBase = "/api/events/" + eventId;
// ヘッダーに使えない文字が混ざった不正なトークンは送らない
const adminHeaders = adminToken && /^[a-z0-9]+$/.test(adminToken) ? { "X-Admin-Token": adminToken } : {};
let current = null;
let editingName = null; // 集計表の名前をクリックして編集中の回答者名

async function load() {
  const data = await api(apiBase, { headers: adminHeaders });
  const isFirst = !current;
  current = data;
  document.title = data.name + " | イベント日程調整";
  $("event-title").textContent = data.name;
  $("event-expiry").textContent = "このイベントは " + formatDate(data.expiresAt) + " に自動削除されます。";
  $("admin-warning").hidden = adminToken === null || data.isAdmin;
  $("recover-section").hidden = data.isAdmin;
  if (adminToken) {
    if (data.isAdmin) {
      // 管理用URLを開いたら、この端末に保存しておく（失くしてもトップページから開ける）
      saveMyEvent({ id: data.id, name: data.name, adminToken, createdAt: data.createdAt, expiresAt: data.expiresAt });
    } else {
      // 再発行などで無効になった管理用URLは、保存一覧から外す
      const saved = loadMyEvents().find((e) => e.id === data.id);
      if (saved && saved.adminToken === adminToken) removeMyEvent(data.id);
    }
  }
  renderDecided();
  renderAdmin();
  renderResults();
  if (isFirst) renderAnswerForm(); // 更新時に入力中の回答を消さない
}

async function firstLoad() {
  $("loading").hidden = false;
  $("load-error").hidden = true;
  try {
    await load();
    $("event-view").hidden = false;
  } catch (err) {
    $("load-error-text").textContent = err.message;
    $("load-error").hidden = false;
  } finally {
    $("loading").hidden = true;
  }
}

function renderDecided() {
  const decided = current.candidates.find((c) => c.id === current.decidedCandidateId);
  $("decided").replaceChildren(...(decided ? [
    h("div", { class: "banner" },
      h("div", { class: "label" }, "🎉 開会日が確定しました"),
      h("div", { class: "date" }, decided.label)),
  ] : []));
}

function renderAdmin() {
  if (!current.isAdmin) {
    $("admin-panel").replaceChildren();
    return;
  }
  const rows = current.candidates.map((c) => {
    const isDecided = c.id === current.decidedCandidateId;
    const label = isDecided ? "確定を解除" : current.decidedCandidateId ? "この日に変更" : "この日に確定";
    return h("div", { class: "decide-row" },
      h("div", { class: "info" },
        h("strong", null, c.label), h("br"),
        "○ " + c.yes + "人 ",
        c.isBest && h("span", { class: "badge" }, "★最多"),
        isDecided && h("span", { class: "badge fixed" }, "確定")),
      h("button", {
        type: "button",
        class: isDecided ? "danger" : "",
        "aria-label": c.label + "：" + label,
        onclick: () => decide(isDecided ? null : c),
      }, label));
  });
  $("admin-panel").replaceChildren(h("section", { class: "card admin" },
    h("h2", null, "🔑 開催者メニュー"),
    h("p", { class: "notice" }, "このページのURLは管理用です。参加者には共有しないでください。"),
    h("span", { class: "field-label" }, "参加者用URL（こちらを共有）"),
    urlBox(location.origin + "/e/" + eventId, "参加者用URL"),
    h("span", { class: "field-label" }, "開会日の確定"),
    ...rows,
    h("span", { class: "field-label" }, "復旧用パスワード"),
    h("p", { class: "hint" }, current.hasRecoveryPassword
      ? "設定済みです。管理用URLを失くしても、参加者用ページの下にある「管理用URLを失くした場合」から再発行できます。変更する場合は新しいパスワードを入力してください。"
      : "未設定です。設定しておくと、管理用URLを失くしても別の端末から再発行できます。"),
    h("div", { class: "row" },
      h("input", {
        type: "password",
        id: "new-recovery-password",
        maxlength: "64",
        autocomplete: "new-password",
        placeholder: RECOVERY_MIN + "文字以上",
        "aria-label": "新しい復旧用パスワード",
      }),
      h("button", { type: "button", onclick: setRecovery },
        current.hasRecoveryPassword ? "変更" : "設定")),
    h("p", { class: "hint" }, "このイベントは " + formatDate(current.expiresAt) + " に自動削除されます（作成から90日）。")));
}

async function setRecovery(e) {
  const button = e.currentTarget;
  const input = $("new-recovery-password");
  const password = input.value;
  if (password.length < RECOVERY_MIN) {
    toast("復旧用パスワードは" + RECOVERY_MIN + "文字以上にしてください");
    input.focus();
    return;
  }
  button.disabled = true;
  try {
    await postJson(apiBase + "/recovery-password", { password }, adminHeaders);
    toast("復旧用パスワードを設定しました");
    await load();
  } catch (err) {
    toast(err.message);
    button.disabled = false;
  }
}

$("recover-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const error = $("recover-error");
  const submit = $("recover-submit");
  const password = $("recover-password").value;
  error.textContent = "";
  if (!password) {
    error.textContent = "復旧用パスワードを入力してください。";
    $("recover-password").focus();
    return;
  }
  if (!confirm("管理用URLを再発行しますか？\nこれまでの管理用URLは使えなくなります。")) return;
  submit.disabled = true;
  try {
    const result = await postJson(apiBase + "/recover", { password });
    toast("管理用URLを再発行しました");
    location.replace(result.adminUrl); // 新しい管理用URLで開き直す（この端末にも保存される）
  } catch (err) {
    error.textContent = err.message;
    submit.disabled = false;
  }
});

async function decide(candidate) {
  const message = candidate
    ? "開会日を「" + candidate.label + "」に確定しますか？"
    : "開会日の確定を解除しますか？";
  if (!confirm(message)) return;
  const buttons = $("admin-panel").querySelectorAll(".decide-row button");
  buttons.forEach((b) => { b.disabled = true; });
  try {
    await postJson(apiBase + "/decide", { candidateId: candidate ? candidate.id : null }, adminHeaders);
    toast(candidate ? "開会日を確定しました" : "確定を解除しました");
    await load();
  } catch (err) {
    toast(err.message);
    buttons.forEach((b) => { b.disabled = false; });
  }
}

function renderAnswerForm() {
  const fields = current.candidates.map((c) => {
    const choices = CHOICES.map((choice) =>
      h("label", { class: "choice " + choice.cls },
        h("input", { type: "radio", name: "answer-" + c.id, value: choice.value }),
        h("span", null, h("b", null, choice.value), choice.text)));
    const comment = h("div", { class: "answer-comment" },
      h("input", {
        type: "text",
        name: "comment-" + c.id,
        maxlength: MAX_COMMENT,
        placeholder: "コメント（任意）例：19時以降なら可",
        "aria-label": c.label + "へのコメント",
        autocomplete: "off",
      }));
    return h("fieldset", { class: "answer" },
      h("legend", null, c.label),
      h("div", { class: "choices" }, ...choices),
      comment);
  });
  $("answer-list").replaceChildren(...fields);
}

function renderResults() {
  const { candidates, responses, decidedCandidateId } = current;
  if (!responses.length) {
    $("results").replaceChildren(h("p", { class: "hint" }, "まだ回答がありません。"));
    return;
  }
  const classOf = Object.fromEntries(CHOICES.map((c) => [c.value, "v-" + c.cls]));
  const head = h("tr", null,
    h("th", { class: "date", scope: "col" }, "候補日"),
    h("th", { scope: "col" }, "○の数"),
    ...responses.map((r) => h("th", { class: "person", scope: "col" },
      h("button", {
        type: "button",
        class: "person-name",
        title: "クリックして回答を編集",
        "aria-label": r.name + "さんの回答を編集",
        onclick: () => startEdit(r),
      }, r.name))));
  const rows = candidates.map((c) => {
    const isDecided = c.id === decidedCandidateId;
    return h("tr", { class: isDecided ? "decided" : c.isBest ? "best" : "" },
      h("th", { class: "date", scope: "row" }, c.label,
        (c.isBest || isDecided) && h("br"),
        c.isBest && h("span", { class: "badge" }, "★最多"),
        isDecided && h("span", { class: "badge fixed" }, "確定")),
      h("td", { class: "total" }, c.yes + "人"),
      ...responses.map((r) => {
        const value = r.answers[c.id];
        const comment = r.comments && r.comments[c.id];
        return h("td", { class: classOf[value] || "" }, value || "－",
          comment && h("span", { class: "cell-comment" }, comment));
      }));
  });
  $("results").replaceChildren(
    h("p", { class: "hint" }, "回答者 " + responses.length + "人。○が最も多い日に「★最多」を表示しています。自分の名前をクリックすると、回答とコメントを編集できます。"),
    h("div", { class: "table-wrap", tabindex: "0", role: "region", "aria-label": "集計表" },
      h("table", null, h("thead", null, head), h("tbody", null, ...rows))));
}

// 集計表の名前クリックで、その人の回答をフォームに読み込んで編集できるようにする（パスワードなし）
function startEdit(response) {
  editingName = response.name;
  const nameInput = $("person-name");
  nameInput.value = response.name;
  nameInput.readOnly = true;
  for (const c of current.candidates) {
    const radios = document.querySelectorAll('input[name="answer-' + c.id + '"]');
    radios.forEach((radio) => { radio.checked = radio.value === response.answers[c.id]; });
    const commentInput = document.querySelector('input[name="comment-' + c.id + '"]');
    if (commentInput) commentInput.value = (response.comments && response.comments[c.id]) || "";
  }
  $("answer-title").textContent = response.name + "さんの回答を編集";
  $("answer-submit").textContent = "回答を更新";
  $("edit-hint").hidden = false;
  $("edit-actions").hidden = false;
  $("answer-error").textContent = "";
  $("answer-form").scrollIntoView({ behavior: "smooth", block: "start" });
  toast(response.name + "さんの回答を編集中です");
}

function endEdit() {
  editingName = null;
  $("person-name").readOnly = false;
  $("answer-title").textContent = "出欠を回答する";
  $("answer-submit").textContent = "回答を送信";
  $("edit-hint").hidden = true;
  $("edit-actions").hidden = true;
}

$("answer-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const error = $("answer-error");
  const submit = $("answer-submit");
  error.textContent = "";
  const name = $("person-name").value.trim();
  if (!name) {
    error.textContent = "お名前を入力してください。";
    $("person-name").focus();
    return;
  }
  const answers = {};
  for (const c of current.candidates) {
    const checked = form.querySelector('input[name="answer-' + c.id + '"]:checked');
    if (!checked) {
      error.textContent = "「" + c.label + "」の回答を選んでください。";
      form.querySelector('input[name="answer-' + c.id + '"]').focus();
      return;
    }
    answers[c.id] = checked.value;
  }
  const comments = {};
  for (const c of current.candidates) {
    const input = form.querySelector('input[name="comment-' + c.id + '"]');
    const text = input ? input.value.trim() : "";
    if (text) comments[c.id] = text;
  }
  const isEditing = editingName === name;
  submit.disabled = true;
  try {
    try {
      await postJson(apiBase + "/responses", { name, answers, comments, overwrite: isEditing });
    } catch (err) {
      if (err.code !== "duplicate_name") throw err;
      if (!confirm(err.message + "\nご本人の回答を修正する場合は「OK」で上書きします。別の方の場合は「キャンセル」を押し、区別できる名前に変えてください。")) {
        error.textContent = "まだ送信していません。区別できる名前に変えて送信してください。";
        return;
      }
      await postJson(apiBase + "/responses", { name, answers, comments, overwrite: true });
    }
    form.reset();
    endEdit();
    toast(isEditing ? "回答を更新しました" : "回答を送信しました");
  } catch (err) {
    error.textContent = err.message;
    return;
  } finally {
    submit.disabled = false;
  }
  await refresh();
  $("results").scrollIntoView({ behavior: "smooth", block: "center" });
});

async function refresh() {
  $("refresh").disabled = true;
  try {
    await load();
    return true;
  } catch (err) {
    toast(err.message);
    return false;
  } finally {
    $("refresh").disabled = false;
  }
}

$("edit-cancel").addEventListener("click", () => {
  $("answer-form").reset();
  endEdit();
  $("answer-error").textContent = "";
  toast("編集をやめました");
});
$("refresh").addEventListener("click", async () => {
  if (await refresh()) toast("最新の状態に更新しました");
});
$("retry").addEventListener("click", firstLoad);
firstLoad();
`;
