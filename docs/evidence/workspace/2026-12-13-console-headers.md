# Console の配信ヘッダーの検査（2026-12-13）

[観測記録](../README.md)

判定基準は [Console の配信ヘッダーの検査](../../verification/testing/local-checks.html#console-delivery-headers)が定める。同じ日に、成果物への同梱、開発サーバーの応答、ローカルプレビューでの適用を別々に確認した。いずれもローカルの合成環境での結果である。

## 成果物への同梱

| 項目 | 内容 |
| --- | --- |
| 対象 | 基点 `35dae1d6bd84f673f10d8f028f98a63e225a2bb9f79aa7325470a35e9af87d17` へ追加した配信設定 |
| 環境 | Linux x64、Node.js 26.12.1、pnpm 11.25.0、cf CLI 1.0.0-beta.21、Vite 8.3.5 |

- `pnpm run build` は Console の `_headers` を cf build の静的アセット成果物に含めた。
- prebuilt dry run が成功した。
- Console のテストは、成果物の CSP の各指令と残り三つのヘッダーを解析し、ビルド済み HTML にインラインの script、style、イベント属性がないことを確認した。
- HSTS は設定していない。

## 開発サーバーの応答

同じ対象と環境で `pnpm run dev` を起動し、`curl` で `http://127.0.0.1:5173/` と `/manifest.webmanifest` を取得した。

- 両方の応答が 200 だった。
- CSP、X-Content-Type-Options、Referrer-Policy、X-Frame-Options は付いていなかった。
- この開発サーバーでは `_headers` の適用を確認できなかった。成果物への同梱とは区別する。
- Worker を静的ファイルの前に追加する構成変更は行っていない。

## ローカルプレビューでの適用

| 項目 | 内容 |
| --- | --- |
| 対象 | 基点 `8eec6954a9f6f81004ed390a4fcab73ca1adf8e481f11c51113d6b40fe2fd8c4` へ追加したローカルプレビュー検査 |
| 環境 | 上記の環境に加えて Miniflare 5.20261019.2-beta、workerd 1.20261019.1 |

- ビルド済み Broker と静的アセットを読み込み、ヘッダーを手動で注入せずに確認した。
- `/` と `/manifest.webmanifest` の応答が 200 で、本文が成果物と同一だった。
- 指定の CSP と残り三つのヘッダーが付いた。HSTS は付かなかった。
- 外向き通信を拒否した検査で、Console の全 92 テストが成功した。

## 未確認の範囲

実 Workers 上のヘッダー適用、ブラウザによる CSP と埋め込み拒否、スマートフォン実機、指定版の Node.js 24.24.0 は確認していない。ローカルプレビューの結果は、本番へのデプロイや実ブラウザの検証ではない。
