# TOTP Authenticator

Google Authenticator 互換の TOTP（RFC 6238）認証アプリ。フレームワークなしの静的 PWA と同期 API を、1 つの Cloudflare Worker（静的アセット + D1）から同一オリジンで配信します。

**https://fable52-totp.6u.workers.dev/**

## 特長

- **最小操作でコピー** — 行の右端に `1`〜`9`, `0` を表示。対応する数字キーを押すだけでコードをコピー（クリック / タップでも可）。
- **残り時間は 1 本のバー** — 行ごとのタイマーではなく、画面最上部の Linear Progress Indicator で表示。
- **並び替え** — 最後に使用した順（既定）/ 使用頻度順 / 追加した順。
- **追加方法** — アプリ内カメラで QR スキャン / セットアップキー入力 / 貼り付け（Ctrl+V）/ ドラッグ＆ドロップ。貼り付けとドロップは QR 画像・`otpauth://` URL・セットアップキーのいずれにも対応。Google Authenticator のエクスポート QR（`otpauth-migration://`）も一括取り込み可。
- **サイドメニュー** — アーカイブ、統計（コピー・追加・アーカイブの履歴）と設定（アカウント名とシークレットキーのエクスポート / インポート、テーマ、言語）。
- **クラウド同期** — Google One Tap でログインすると、シークレットキーを Cloudflare に暗号化保存して端末間で同期。
- **PWA** — フルスクリーン表示・オフライン動作・インストール可能。日本語 / English / 中文（简体） / 한국어 / Tiếng Việt。

### キーボード

| キー | 動作 |
|---|---|
| `1`–`9`, `0` | 上から n 番目のコードをコピー |
| `/` | 検索（`Enter` で先頭をコピー、`Esc` で解除） |
| `N` / `S` | セットアップキー入力 / QR スキャン |
| `Ctrl+V` | QR 画像・URL・キーを貼り付けて追加 |

## 構成

```
index.html, styles.css      UI（フレームワークなし）
js/totp.js                  Base32 + HOTP/TOTP（WebCrypto）
js/parse.js                 otpauth:// / otpauth-migration:// / エクスポート JSON / 素のキーの解析
js/store.js                 localStorage 永続化、並び替え、同期マージ（LWW + tombstone）
js/qr.js                    QR デコード（BarcodeDetector → jsQR フォールバック）とカメラ
js/sync.js                  Google Identity Services + Worker との同期
js/config.js                Google クライアント ID と Worker URL
sw.js                       オフライン用 Service Worker
worker/                     Cloudflare Worker（/api の同期 API + 静的アセット配信の設定）
_headers                    セキュリティヘッダー
scripts/build.sh            dist/ の組み立て（Service Worker のバージョン刻印）
pages-redirect/             旧 GitHub Pages URL からのリダイレクト
tests/                      node:test によるユニットテスト
```

```bash
npm test
```

```bash
npm run serve
```

## デプロイ（Cloudflare）

```bash
npm run deploy
```

`CLOUDFLARE_API_TOKEN`（または `wrangler login`）が必要です。`dist/` を組み立てて Worker `fable52-totp` をデプロイします。

## クラウド同期のセットアップ

1. [Google Cloud Console](https://console.cloud.google.com/apis/credentials) で OAuth クライアント ID（ウェブ アプリケーション）を作成し、
   「承認済みの JavaScript 生成元」に `https://fable52-totp.6u.workers.dev` を追加する。
2. そのクライアント ID を `js/config.js` の `googleClientId` と `worker/wrangler.toml` の `GOOGLE_CLIENT_ID` に設定する。
3. `npm run deploy` でデプロイする（詳細は [worker/README.md](worker/README.md)）。

クライアント ID が空の間は、ログイン UI は「未設定」と表示され、アプリは端末内保存のみで動作します。

## セキュリティモデル

- コード生成はすべて端末内（WebCrypto）。ログインしない限りシークレットキーは外部に送信されません。
- 厳格な CSP（インラインスクリプト不可、接続先は自サイト・Google ログイン・同期 Worker のみ）。アカウント名などの外部入力はすべて `textContent` で描画。
- 同期 API は Google ID トークン（RS256, `aud`/`iss`/`exp` 検証）で認証し、30 日有効の HMAC 署名セッショントークンを発行。
- 保管データはユーザーごとに HKDF で導出した鍵による AES-256-GCM で暗号化（D1 のダンプだけでは復号不可）。
  **エンドツーエンド暗号化ではありません**: Worker のシークレットにアクセスできる運用者は復号可能です。
- ログアウト / クラウドデータ削除を行うと、そのアカウントの全セッショントークンをサーバー側で失効させます。別の Google アカウントでログインした場合、端末内データを統合する前に確認します。
- アプリと API は専用オリジン（Cloudflare Worker）から配信され、他サイトと `localStorage` を共有しません。CSP・HSTS・`frame-ancestors 'none'` などは HTTP ヘッダー（`_headers`）で付与します。
- シークレットキーは端末の `localStorage` に平文で保存されます（Google Authenticator と同様、端末自体の保護が前提）。共有 PC では使用しないでください。

## ライセンス

MIT。QR デコードに [jsQR](https://github.com/cozmo/jsQR)（Apache-2.0）を同梱しています。
