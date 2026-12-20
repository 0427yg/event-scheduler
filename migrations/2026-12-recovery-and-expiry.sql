-- 既存の本番D1に「管理用URLの復旧」と「90日での自動削除」を追加する移行用SQL。
-- 一度だけ実行してください（2回目は「duplicate column name」エラーになりますが、データには影響しません）。
--   npm run db:migrate:remote
-- 新しく作るデータベースには不要です（schema.sql に含まれています）。

ALTER TABLE events ADD COLUMN recovery_salt TEXT;
ALTER TABLE events ADD COLUMN recovery_hash TEXT;
ALTER TABLE events ADD COLUMN recovery_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE events ADD COLUMN recovery_locked_until TEXT;
CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);
