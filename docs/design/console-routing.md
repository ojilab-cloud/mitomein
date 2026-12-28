# Console のルーティング

[Console の設計方針](console.md) · [本人の認証と承認](human.md) · [Workload の認証](workload.md)

## 画面と URL

[サイドバー](../../apps/console/src/Layout.tsx)には通常のリンクを使います。[Navigation API のハンドラー](../../apps/console/src/routes.ts)は、同じオリジンの既知の画面と申請・ペアリングのリンクだけを処理します。再読み込みやログイン先への移動、フォーム送信、ダウンロードはブラウザに任せます。非対応ブラウザでもリンク先を直接開けます。

[Console](../../apps/console/src/Console.tsx) は認証前にフラグメントを URL から除き、本人のセッションを確認してから Broker に内容を問い合わせます。ログインを挟む場合は、通常画面のパスまたは確認用フラグメントだけを sessionStorage で一度引き継ぎます。明示したリンクを保存済みの復帰先より優先し、既知の形式以外は復帰先に使いません。

| 画面 | パス | 動作 |
| --- | --- | --- |
| 概要 | `/` | 承認待ち一覧の先頭5件とトークンの概要から各画面に移動する |
| トークン | `/tokens` | 有効と要確認を区別し、対象と権限を個別に開く |
| CLI セッション | `/cli-sessions` | 有効なセッションの完全な ID を詳細で確認し、Drawer で個別失効を確定する |
| 承認待ち | `/requests` | 未判断の申請から詳細を開く |
| Permission Sets | `/permission-sets` | 集合の一覧から詳細を開く |
| 判断の履歴 | `/requests/history` | 一覧の絞り込みと詳細の ID を区別する |
| 外部連携 | `/integrations` | OAuth への移動とコールバックは Broker に任せる |
| ポリシー | `/policies` | 未保存の編集内容を URL に含めない |
| 申請詳細、CLI ログイン確認 | 既存のフラグメントを受け付ける | 手続き ID をパスやクエリーに移すと、ページ取得時にサーバーへ送信される。現行の一度限りの引き継ぎを保つ |

Policy は版を持たず、詳細の識別には不変の Policy ID を使います。Permission Set や提案の画面では保存済み ID と未送信の入力を区別し、URL への移動だけで作成・受理・取り消しを送信しません。

## 配信側の制約

移行前の本番（`1a336915fbd4`）で HTML へのナビゲーションとして GET したところ、`/` は 200 の HTML、`/requests`、`/policies`、`/integrations` は 404 の Problem Details でした。ブラウザ内で履歴だけを書き換えても、直接開いたときには Console が起動しません。[Worker の設定](../../apps/broker/cloudflare.config.ts)と[リリース成果物の検査](../../scripts/lib/release-bundle.mjs)はいずれも、未一致のパスを自動で HTML に置き換えない設定です。配布先の検証条件とも一致させる必要があります。

[Cloudflare の SPA 配信](https://developers.cloudflare.com/workers/static-assets/routing/single-page-application/)では、静的なファイルに一致しないナビゲーションにもトップページを返せます。現行の互換日付では、設定次第で Worker より静的な配信が優先されます。ログイン開始とコールバックもブラウザのナビゲーションなので、API への Fetch が成功するだけでは認証の動作を確認できません。

### ローカルの Worker での比較

ビルドした Worker と Console の静的ファイルを Miniflare で読み込み、配信の条件だけを変えて比較しました。互換日付は現行の 2026-10-01 です。画面と認証の GET にはナビゲーションを示すヘッダーを付け、リダイレクトは追跡せず、HTTP ステータスと本文を確認しました。

| 配信方式 | 一覧などの固定4パス | 未知のパス | 存在しない JavaScript |
| --- | --- | --- | --- |
| 移行前の設定 | 404 | 404 | 404 |
| パスごとに HTML を配置 | 200、トップページと同じ HTML | 404 | 404 |
| 固定パスだけを `/index.html` に内部転送 | 307 で `/` に移動 | 404 | 404 |
| 固定パスだけを `/` に内部転送 | 200、トップページと同じ HTML | 404 | 404 |
| SPA 配信のみ | 404 | 404 | 404 |
| SPA 配信で `/v1/*` と `/healthz` を Worker 優先に指定 | 200、トップページと同じ HTML | 200、HTML | 200、HTML |

どの方式でも、未知の API は 404、ヘルスチェックは 200 の JSON、認証設定を与えていないログイン開始とコールバックは 503 の Problem Details でした。SPA 配信のみの結果は Cloudflare の説明から期待した動作と異なります。ローカルの結果を本番の挙動とはみなしません。

現在はルート以外の固定パスに、[Cloudflare の内部転送](https://developers.cloudflare.com/workers/static-assets/redirects/)で `/` の内容を返します。配布対象の [_redirects](../../apps/console/public/_redirects) に対象のパスだけを列挙すると、アドレスバーのパスと既存の Content Security Policy、未知のパスの 404 応答を維持できます。

## ブラウザでの比較

リポジトリの外で、[Lit](https://lit.dev/docs/) 3.3.3 の開いた Shadow DOM にリンクを置き、次の二方式を比較しました。Vite 8.3.5 でビルドし、Chrome for Testing 161.0.8219.4 で操作しました。Playwright で画面へのリクエストには同じ HTML、ログインへのリクエストには識別用の応答を返し、表示内容、URL、文書の識別子、リクエスト先を照合しました。本番の認証処理は実行していません。

- [Navigation API](https://developer.mozilla.org/en-US/docs/Web/API/Navigation_API) と [URLPattern](https://developer.mozilla.org/en-US/docs/Web/API/URLPattern) で、画面として登録した二つのパスへの遷移だけをブラウザ内で処理する方式。
- SolidJS とその Web ランタイム各 2.0.6 に [Solid Router](https://github.com/solidjs/solid-router) 2.0.1 を組み合わせる方式。[通常のリンクを処理する範囲](https://www.npmjs.com/package/@solidjs/router/v/2.0.1)を既定設定と明示指定の両方で確認した。

| 操作 | Navigation API | Solid Router 既定 | Solid Router で対象リンクを明示 |
| --- | --- | --- | --- |
| Lit 内のリンクからポリシーを開く | 同じ文書で遷移 | 同じ文書で遷移 | 同じ文書で遷移 |
| 戻る・進む | URL と表示が一致 | URL と表示が一致 | URL と表示が一致 |
| ポリシーを再読み込み | 新しい文書で復元 | 新しい文書で復元 | 新しい文書で復元 |
| 通常のリンクから同一オリジンのログインを開く | サーバーに到達 | サーバーに届かず、本文が空になる | サーバーに到達 |
| 外部遷移と明示したログインリンクを開く | サーバーに到達 | サーバーに到達 | サーバーに到達 |

Solid Router を使う場合、`explicitLinks` を有効にし、画面遷移のリンクだけに `link` 属性を付ける方式が候補です。既定設定で個別に除外する方式では、Broker へのリンクを追加するたびに除外指定が必要になります。

## 採用理由と検証範囲

標準のリンクとサーバー側の直接配信を基本とし、対応ブラウザでは Navigation API で画面の再読み込みを省きます。非対応のブラウザでも通常のページ移動ができれば、互換用のルーターを別に実装する必要はありません。URLPattern は必須ではなく、固定パスの照合には URL のパス名だけでも足ります。

[MDN の互換性データ](https://github.com/mdn/browser-compat-data/blob/main/api/Navigation.json)では、navigate イベントの対応開始は Chrome 102、Firefox 147、Safari 26.2 です。これは今回の画面遷移を各ブラウザで確認した結果ではありません。[Chrome の検査](../../apps/console/test/browser-shell.mjs)と[配信テスト](../../apps/console/test/headers.test.ts)に加え、本番と他のブラウザで確認する観点は次のとおりです。

1. 内部転送の定義を含むリリース成果物で、直接アクセス、再読み込み、認証用のリダイレクト、セキュリティヘッダー、API のエラー応答を確認する。
2. ログイン後は検証済みの Console 内の遷移先だけに戻す。既存の申請 URL とペアリング URL を未ログインの状態で開き、対象を一度だけ復元できるか確認する。
3. 修飾キー付きクリック、別タブ、キーボード操作、フォーカス、スクロール位置、編集中の移動、通信中の戻る操作を確認する。判断の再送や別の申請の表示がないことを確かめる。
4. Firefox と Safari でも操作し、通常のページ移動に戻す場合の動作も確認する。独自に管理する処理が増える場合は、Solid Router の明示指定方式と比較し直す。
