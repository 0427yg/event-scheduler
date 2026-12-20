-- イベント開会日程調整アプリ D1 スキーマ（何度実行しても安全）

CREATE TABLE IF NOT EXISTS events (
  id                   TEXT PRIMARY KEY,
  name                 TEXT NOT NULL,
  admin_token_hash     TEXT NOT NULL,  -- 管理トークンの SHA-256（16進）。平文は保存しない
  decided_candidate_id TEXT,           -- 確定した候補日。未確定なら NULL
  created_at           TEXT NOT NULL,  -- 作成日時（ISO 8601）。作成から90日で自動削除
  recovery_salt         TEXT,          -- 復旧用パスワードのソルト（16進）。未設定なら NULL
  recovery_hash         TEXT,          -- 復旧用パスワードの PBKDF2-SHA256（16進）。平文は保存しない
  recovery_failures     INTEGER NOT NULL DEFAULT 0, -- 連続で間違えた回数
  recovery_locked_until TEXT           -- 間違いが続いたときのロック解除日時（ISO 8601）
);

CREATE TABLE IF NOT EXISTS candidates (
  id         TEXT PRIMARY KEY,
  event_id   TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  label      TEXT NOT NULL,
  sort_order INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS responses (
  id         TEXT PRIMARY KEY,
  event_id   TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS answers (
  response_id  TEXT NOT NULL REFERENCES responses(id) ON DELETE CASCADE,
  candidate_id TEXT NOT NULL REFERENCES candidates(id) ON DELETE CASCADE,
  value        TEXT NOT NULL CHECK (value IN ('○', '△', '×')),
  comment      TEXT NOT NULL DEFAULT '',  -- 候補日ごとの任意コメント。既存DBへは ALTER TABLE answers ADD COLUMN comment TEXT NOT NULL DEFAULT '' で追加
  PRIMARY KEY (response_id, candidate_id)
);

-- 期限切れイベントの削除（毎日の定期実行）用
CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);

CREATE INDEX IF NOT EXISTS idx_candidates_event ON candidates(event_id, sort_order);

-- 同じイベント内で同じ名前の回答は1件だけ（二重集計の防止）
CREATE UNIQUE INDEX IF NOT EXISTS idx_responses_event_name ON responses(event_id, name);
