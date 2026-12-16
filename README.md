# イベント開会日程調整アプリ（サーバー保存版）

イベントの候補日に参加者が ○・△・× で回答し、開催者が開会日を決めるWebアプリです。
Cloudflare Workers（画面とAPI）と D1（データベース）だけで動き、小規模な利用なら無料枠に収まります。

本番URL: https://event-scheduler.event-scheduler-yg.workers.dev

## 使い方

### 開催者

1. トップページ（`/`）でイベント名を入力し、候補日をカレンダーから選んで追加します（時刻は時間単位、省略可）。「イベントを作成して保存」を押します。
2. 表示された2つのURLを控えます。
   - **参加者用URL** `/e/<ID>`：参加者に送ります。
   - **管理用URL** `/e/<ID>?admin=<管理トークン>`：開催者だけが保管します。**あとから再表示できません。**
3. 回答が集まったら管理用URLを開き、「開催者メニュー」で開会日を確定します。変更と解除も同じ場所でできます。

### 参加者

1. 届いたURLを開きます（イベントコードの入力は不要）。
2. 名前を入力し、すべての候補日に ○・△・× を付けます。コメントは候補日ごとに書けます（任意、各100文字まで）。「回答を送信」を押します。
3. 同じページで集計結果を確認できます。コメントは集計表の各候補日のマスに、○△×の下に表示されます。開会日が確定すると、ページ上部に大きく表示されます。

回答を直したいときは、集計表で自分の名前をクリックしてください。登録済みの回答とコメントがフォームに読み込まれ、修正して「回答を更新」を押すと上書きされます（パスワードはありません）。同じ名前でもう一度送信する方法でも、確認のうえ上書きできます。

## ファイル構成

| ファイル | 内容 |
| --- | --- |
| `src/index.js` | Worker本体（HTML配信とAPI） |
| `schema.sql` | D1のテーブル定義 |
| `wrangler.toml` | Cloudflareの設定 |
| `package.json` | コマンドと開発用の依存関係 |

## PCで編集する（GitHub経由）

```sh
git clone <このリポジトリのURL>
cd event-scheduler
claude   # このフォルダでClaude Codeを開く
```

Muse側とPC側の両方で編集する場合は、編集前に `git pull`、編集後に
`git add -A && git commit -m "変更内容" && git push` で同期してください。
APIトークンなどの秘密情報はリポジトリに含まれていません（`.env*` と
`.dev.vars*` は `.gitignore` で除外済み）。`wrangler.toml` の
`database_id` は本番D1の識別子で、秘密情報ではありません。

## ローカル開発

Node.js が必要です（対応バージョンは Wrangler の要件に従ってください）。
ローカルではCloudflareアカウントも `database_id` の書き換えも不要です。

```sh
npm install
npm run db:schema:local   # 初回のみ。ローカル用D1にテーブルを作成
npm run dev               # 表示されたURL（通常 http://localhost:8787）を開く
```

ローカルのデータは `.wrangler/` に保存されます。構文チェックは `npm run check` です。

## デプロイ手順

1. [Cloudflare](https://dash.cloudflare.com/sign-up) でアカウントを作成します（無料プランで可）。
2. 依存関係をインストールしてログインします。

   ```sh
   npm install
   npx wrangler login
   ```

3. D1データベースを作成します。

   ```sh
   npx wrangler d1 create event-scheduler-db
   ```

   設定ファイルへの自動追記を尋ねられた場合は「いいえ」を選んでください（設定が重複するのを防ぐため）。

4. 表示された `database_id` を `wrangler.toml` の `database_id` と置き換えます（このリポジトリには本番の値が入っているため、既存の本番環境へデプロイする場合は手順3〜5は不要です）。
5. 本番のD1にテーブルを作成します。

   ```sh
   npx wrangler d1 execute event-scheduler-db --remote --file=./schema.sql
   ```

6. デプロイします。

   ```sh
   npx wrangler deploy
   ```

   表示された `https://event-scheduler.<サブドメイン>.workers.dev` を開けば利用できます。

2回目以降の更新は手順6だけで済みます。

## 無料枠の目安

| 項目 | 無料枠 |
| --- | --- |
| Workers リクエスト | 10万回／日 |
| D1 読み取り | 500万行／日 |
| D1 書き込み | 10万行／日 |
| D1 容量 | 合計5GB（1データベース500MB） |

イベントページを1回開くと2リクエスト（HTMLとAPI）を使います。
D1の読み取りは、おおよそ「回答者数 × 候補日数 × 2」行です（20人・10候補なら約400行）。
数値は変更されることがあるため、最新の値は [Workers](https://developers.cloudflare.com/workers/platform/pricing/) と [D1](https://developers.cloudflare.com/d1/platform/pricing/) の公式ページで確認してください。

## API

本文はJSONです。エラー時は `{ "error": "日本語メッセージ", "code": "..." }` を返します。

| メソッドとパス | 本文 | 成功時 |
| --- | --- | --- |
| `POST /api/events` | `{ "name": "忘年会", "candidates": ["12/20(日) 19:00〜"] }` | 201：`id`, `adminToken`, `participantUrl`, `adminUrl` |
| `GET /api/events/:id` | なし | 200：候補日、回答、集計、確定日 |
| `POST /api/events/:id/responses` | `{ "name": "山田", "answers": { "<候補日ID>": "○" }, "comments": { "<候補日ID>": "任意" } }` | 201（上書き時は200） |
| `POST /api/events/:id/decide` | `{ "candidateId": "<候補日ID>" }`（解除は `null`） | 200：`decidedCandidateId` |

- `decide` には `X-Admin-Token: <管理トークン>` ヘッダーが必要です。
- `responses` は、同じ名前の回答があると409（`duplicate_name`）を返します。上書きするには `"overwrite": true` を付けます。
- 主なエラー：400（入力不正）、403（トークン不正）、404（イベントなし）、405（メソッド不正）、409（名前の重複・人数上限）、413（データ過大）

上限は、候補日30個、回答者200人、イベント名100文字、名前40文字、候補日ごとのコメント100文字です。候補日は「12/20(日)」または「12/20(日) 19:00〜」の形式（カレンダー選択、時刻は時間単位）だけを受け付けます。`src/index.js` の `LIMITS` で変更できます。

## セキュリティ上の注意

- **管理用URLを共有しないでください。** 知っている人は誰でも開会日を確定・変更・解除できます。画面共有やスクリーンショットでの写り込みにも注意してください。
- **管理用URLは復元できません。** D1にはトークンのSHA-256ハッシュだけを保存しています。紛失したらイベントを作り直してください。
- **参加者用URLを知っている人は、全員の名前・回答・コメントを見られます。** 集計表の名前をクリックすれば、他の人の回答も編集できます。信頼できる相手にだけ送り、個人情報は書かないでください。
- **イベントの作成にログインは不要です。** トップページを知っている人は誰でも作成でき、送信回数の制限もありません。公開範囲を絞りたい場合は、Cloudflare Access や WAF のレート制限を検討してください。
- **アクセスログに管理トークンが残ることがあります。** URLに含まれるためです。Workersのログ機能を有効にする場合は、閲覧できる人を限定してください。
- **データは自動削除されません。** 不要なイベントはD1から削除してください。回答なども連動して消えます。

  ```sh
  npx wrangler d1 execute event-scheduler-db --remote --command "DELETE FROM events WHERE id = '<ID>'"
  ```
