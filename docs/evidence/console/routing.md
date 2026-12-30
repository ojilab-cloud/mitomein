# Console の配信方式とルーティング方式の比較記録

[Console のルーティング](../../architecture/console/routing.html) · [判定基準](../../verification/console/index.html#delivery-and-routing) · [第三者の仕様](../../knowledge/console.md)

画面別 URL の導入時に、配信方式とブラウザ内の遷移方式を比較した結果を記録する。元の記述は 2026-12-27 のコミット `03927b8` で追加した。元の記述に実行日の記載はない。ローカルの結果を本番の挙動とはみなさず、現在の実装の証拠としても扱わない。

## 移行前の本番での直接アクセス

移行前の本番（`1a336915fbd4`）で HTML へのナビゲーションとして GET したところ、`/` は 200 の HTML、`/requests`、`/policies`、`/integrations` は 404 の Problem Details だった。

## ローカルの Worker での比較

ビルドした Worker と Console の静的ファイルを Miniflare で読み込み、配信の条件だけを変えて比較した。互換日付は現行の 2026-10-01 である。画面と認証の GET にはナビゲーションを示すヘッダーを付け、リダイレクトは追跡せず、HTTP ステータスと本文を確認した。

| 配信方式 | 一覧などの固定4パス | 未知のパス | 存在しない JavaScript |
| --- | --- | --- | --- |
| 移行前の設定 | 404 | 404 | 404 |
| パスごとに HTML を配置 | 200、トップページと同じ HTML | 404 | 404 |
| 固定パスだけを `/index.html` に内部転送 | 307 で `/` に移動 | 404 | 404 |
| 固定パスだけを `/` に内部転送 | 200、トップページと同じ HTML | 404 | 404 |
| SPA 配信のみ | 404 | 404 | 404 |
| SPA 配信で `/v1/*` と `/healthz` を Worker 優先に指定 | 200、トップページと同じ HTML | 200、HTML | 200、HTML |

どの方式でも、未知の API は 404、ヘルスチェックは 200 の JSON、認証設定を与えていないログイン開始とコールバックは 503 の Problem Details だった。SPA 配信のみの結果は Cloudflare の説明から期待した動作と異なる。ローカルの結果を本番の挙動とはみなさない。

## ブラウザでの比較

リポジトリの外で、[Lit](https://lit.dev/docs/) 3.3.3 の開いた Shadow DOM にリンクを置き、次の二方式を比較した。Vite 8.3.5 でビルドし、Chrome for Testing 161.0.8219.4 で操作した。Playwright で画面へのリクエストには同じ HTML、ログインへのリクエストには識別用の応答を返し、表示内容、URL、文書の識別子、リクエスト先を照合した。本番の認証処理は実行していない。

- [Navigation API](https://developer.mozilla.org/en-US/docs/Web/API/Navigation_API) と [URLPattern](https://developer.mozilla.org/en-US/docs/Web/API/URLPattern) で、画面として登録した二つのパスへの遷移だけをブラウザ内で処理する方式。
- SolidJS とその Web ランタイム各 2.0.6 に [Solid Router](https://github.com/solidjs/solid-router) 2.0.1 を組み合わせる方式。[通常のリンクを処理する範囲](https://www.npmjs.com/package/@solidjs/router/v/2.0.1)を既定設定と明示指定の両方で確認した。

| 操作 | Navigation API | Solid Router 既定 | Solid Router で対象リンクを明示 |
| --- | --- | --- | --- |
| Lit 内のリンクからポリシーを開く | 同じ文書で遷移 | 同じ文書で遷移 | 同じ文書で遷移 |
| 戻る・進む | URL と表示が一致 | URL と表示が一致 | URL と表示が一致 |
| ポリシーを再読み込み | 新しい文書で復元 | 新しい文書で復元 | 新しい文書で復元 |
| 通常のリンクから同一オリジンのログインを開く | サーバーに到達 | サーバーに届かず、本文が空になる | サーバーに到達 |
| 外部遷移と明示したログインリンクを開く | サーバーに到達 | サーバーに到達 | サーバーに到達 |

## 未確認の範囲

本番の配信、Firefox と Safari での画面遷移、本番の認証処理は、この比較では確認していない。確認する観点は[判定基準](../../verification/console/index.html#routing-pending-confirmations)が定める。
