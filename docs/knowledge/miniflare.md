# Miniflare による接続元情報の自動取得

[外部知識](README.md)

Miniflare が起動時に行う接続元情報の取得について、設計の前提に使う挙動を記す。Mitomein がこの取得を止める方法は[開発環境の規則](../development/workspace/index.html#miniflare-cf-fetch-disabled)が定める。

| 項目 | 内容 |
| --- | --- |
| 対象 | Miniflare 5.20261019.2-beta |
| 確認日 | 2026-12-29 |
| 出典 | Miniflare のソースコードの分岐を読んで判断した。取得が実際に起きることは実行して確かめていない |
| 無効化後の観測 | [2026-12-29 の観測記録](../evidence/workspace/2026-12-29-miniflare-cf-fetch.md) |

## 取得の条件と内容

- `cf` の指定がなく、`NODE_ENV` が `test` でもない場合、Miniflare は起動時に Cloudflare のエンドポイントから `cf.json` を取得する。
- `cf.json` の内容は、実行元の IP アドレスから推定した地域とネットワークの情報である。
- 取得した内容は `.wrangler/cache/cf.json` に保存され、30 日間はローカルのキャッシュを再利用する。
- 取得するのは Worker ではなく、Miniflare を動かす Node.js のプロセスである。Worker の外向き通信を遮断する `outboundService` では防げない。

## 取得を止める設定

- Miniflare の `cf` オプションを `false` にすると取得しない。既存のキャッシュも読まない。
- 環境変数 `CLOUDFLARE_CF_FETCH_ENABLED` を `false` にすると取得しない。
- Vite plugin には `cf` の設定項目がない。Vite plugin 経由の起動では環境変数を使う。
- 取得しない場合、Worker の `request.cf` には Miniflare が持つ固定の代替値が入る。

## 成り立たなくなる条件

取得の条件は版に依存する。Miniflare、Vite plugin、cf CLI を更新したときは、取得の条件と止める設定を再確認する。
