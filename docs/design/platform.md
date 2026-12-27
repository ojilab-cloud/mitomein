# 技術選定と依存管理

[全体設計](../README.md) · [詳細設計](README.md) · [暗号方式と鍵の管理](cryptography.md)

Broker を改変できる主体は、承認判断や秘密鍵の利用にも影響を及ぼせます。実行時に読み込むコード、成果物を作る環境、本番へ反映できる権限をそれぞれ管理します。

## コンポーネントと実行基盤

| 対象 | 選定 | 判断の理由 |
| --- | --- | --- |
| Broker | TypeScript、Cloudflare Workers | HTTP 通信と暗号処理に Web 標準 API を利用できる |
| CLI | Rust | ローカルの鍵と子プロセスの生存期間を管理する |
| [Console](console.md) | TypeScript、Vite、SolidJS、Lit。PWA として提供 | ページの状態管理と Web Components の実装を分け、標準の DOM プロパティとイベントで接続する |
| Proxy | 隔離環境に隣接して配置。言語は未決定 | 外向き通信を制御する基盤ごとに配置条件が異なる |

OIDC クライアント秘密、GitHub App 秘密鍵、Webhook Secret は Cloudflare Secrets Store に置き、Worker は Secrets Store バインディングで取得します。登録と設定は[デプロイ手順](../mvp/deploy.md#3-vars-と-secrets-の準備)に従います。

永続データには D1 を使います。MVP の[保存層](storage.md)では、競合する承認、再送検出、取得要求の重複防止を、一つの条件付き SQL 文とトリガーで D1 内に閉じます。Durable Objects は併用しません。D1 実体での動作確認は接続時に行います。

GitHub Installation の検出には Cloudflare Queues を使います。[Webhook](../mvp/github-webhook.md) の受信は署名検証後に小さなメタデータだけを投入し、consumer が GitHub の現在値を読み直します。配送の重複・逆順・再試行上限後の欠落は、冪等な観測更新と定期全件同期で扱い、認可の判断には依存させません。

## サードパーティ依存

Broker ではサードパーティ製のランタイム依存をゼロに保ちます。Console は [Web Standards First](console.md) に従い、状態と表示の依存が複雑な箇所に SolidJS を使い、独立した Web Components が必要な場合に Lit を使います。CLI は鍵管理や暗号処理の安全性を優先し、採用する crate とその推移的依存を精査します。

[依存境界検査](../../scripts/check-boundaries.mjs)は、Console に限りバージョンを固定した SolidJS の実行時依存を許可します。独立した Web Components が必要になるまで Lit は追加しません。[ルーティング](console-routing.md)には専用のライブラリを使いません。

開発・配布用のツールも依存管理の対象です。TypeScript のパッケージ管理には pnpm を使います。pnpm と Cargo の外部直接依存はバージョンを固定し、推移的依存はロックファイルで固定します。更新時には依存の追加理由、変更差分、ビルド時に実行される処理を確認します。

## 標準規格の実装を共有する範囲

[OJILab IdP のパッケージ分割方針](https://github.com/ojilab-cloud/idp/blob/73f09dfac57a112c7f49d2728b6392663a29819a/docs/design/packages.md)に従い、[標準規格を実装したパッケージ](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages)をテストと一緒に取り込みます。取り込み元のコミット SHA と変更点を記録し、以後の修正を照合できるようにします。

| 対象 | 取り込みにあたっての判断 |
| --- | --- |
| base64url、structured-fields、digest-fields | 符号化、HTTP フィールド、本文の検証に利用する |
| http-message-signatures | 署名対象の構築を利用し、ML-DSA-65 の検証とテストを追加する |
| jwk-thumbprint | AKP の鍵表現と識別に必要な範囲を追加する |
| jws | RS256 の署名処理を利用する。保護ヘッダーに課した制約と GitHub・OP の互換性を確認する |
| pkce、oidc-discovery | S256 と Discovery の共通部分を利用する。RP が受信するメタデータの検証範囲を別途確認する |
| problem-details | API のエラー表現を統一する |

標準規格の実装は他の標準パッケージと Web 標準 API にのみ依存させます。委譲の規則はドメイン側に、外部サービスや実行環境に固有の処理は接続先ごとにまとめます。依存方向は静的検査の対象とします。

## ビルドとデプロイ

CI/CD は GitHub Actions、Cloudflare へのデプロイは Cloudflare の cf CLI を使います。Wrangler は開発依存にも加えません。[GitHub Release とビルド来歴](../mvp/release.md)で、固定 builder の署名分離と公式手段による検証を説明します。

ビルド環境には本番の秘密鍵を渡しません。検証した成果物を本番へ反映する権限を、ビルドを実行する権限から分離します。Mitomein 経由で取得できる権限から、Broker 自身のコードや配布経路を書き換えられないようにします。
