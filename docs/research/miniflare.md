# Miniflare による接続元情報の自動取得

[全体設計](../README.md) · [開発環境と検証](../mvp/engineering.md)

ローカルの検査と開発サーバーでは、Miniflare に接続元情報を取得させません。Worker の `request.cf` には、Miniflare が持つ固定の代替値が入ります。

## 調査結果

Miniflare 5.20261019.2-beta は、`cf` の指定がなく `NODE_ENV` が `test` でもない場合、起動時に Cloudflare のエンドポイントから `cf.json` を取得します。内容は実行元の IP アドレスから推定した地域やネットワークの情報で、30 日間はローカルのキャッシュを再利用します。

取得するのは Worker ではなく、Miniflare を動かす Node.js のプロセスです。Worker の外向き通信を遮断する `outboundService` では防げません。

| 起動経路 | 変更前 | 対処 |
| --- | --- | --- |
| `startWorkerd` を使う検査スクリプト | 取得しうる | [共通の起動処理](../../apps/broker/test/support/workerd.ts)で `cf` を `false` にする |
| HTTP 署名の workerd 検査 | 取得しうる | [検査スクリプト](../../scripts/check-httpsig-workerd.mjs)で `cf` を `false` にする |
| `pnpm run dev` | 取得しうる | [Broker の `dev`](../../apps/broker/package.json) で環境変数 `CLOUDFLARE_CF_FETCH_ENABLED` を `false` にする。Vite plugin に `cf` の設定項目がないため |
| Vitest | `NODE_ENV` が `test` の間だけ取得しない | [Vitest の設定](../../vitest.config.ts)で同じ環境変数を `false` にし、`NODE_ENV` に依存させない |

`cf` を `false` にすると、既存のキャッシュも読みません。別の経路で `.wrangler/cache/cf.json` が作られても commit しないよう、階層を問わず Git の管理から除外します。

## `request.cf` の検証

リポジトリに `request.cf` を参照する処理はありません。今後追加する場合は、要求ごとに合成した `cf` を `dispatchFetch` に渡して検証します。代替値や実際の接続元情報を期待値にしません。

## 検証結果

2026-12-29 に、基点 `17aeb05` へ変更を加え、Linux x64、Node.js 24.24.0 で確認しました。ループバックだけを有効にしたネットワーク名前空間で実行し、ファイル操作と接続のシステムコールを記録しました。

| 対象 | 結果 |
| --- | --- |
| HTTP 署名の workerd 検査 | 成功 |
| ゲスト登録の鍵所持証明の検査（`startWorkerd` を使用） | 成功 |
| `NODE_ENV` を `development` にした Vitest の 4 ファイル | 27 件成功 |
| Broker の `dev` | Console の HTML とマニフェストが 200 を返す |

いずれの記録にも、`cf.json` の参照と取得先ホストへの接続試行はありませんでした。型検査も成功しました。

## 制限

- `dev` の検査では、隔離環境で pnpm が依存の照会を始めて停止したため、Console のビルドと `cf dev` を直接実行し、`cf dev` が呼ぶ pnpm を Vite の直接起動に置き換えました。`pnpm run dev` 全体の起動は確認していません。
- `dev` では、別の計測用ホスト `sparrow.cloudflare.com` の名前解決が試みられました。今回の変更は `cf.json` の取得だけを止め、開発ツールのほかの通信は止めません。
- 変更前の状態で取得が起きることは、実行せずにソースコードの分岐から判断しました。
- `pnpm run check` の全体と、`startWorkerd` を使うほかのスクリプトは実行していません。
- `dev` での環境変数の指定は POSIX シェルを前提とします。
- すでに作られたキャッシュは削除しません。
- 起動処理を新しく書く場合、Vitest の外では個別に `cf` を `false` にする必要があります。Miniflare、Vite plugin、cf CLI の更新時は、取得条件を再確認します。
