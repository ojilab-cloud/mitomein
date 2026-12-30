# Miniflare の接続元情報取得を無効にした後の観測（2026-12-29）

[観測記録](../README.md)

規則は [Miniflare の接続元情報取得を無効にする](../../development/workspace/index.html#miniflare-cf-fetch-disabled)が定める。Miniflare 自体の挙動は[外部知識](../../knowledge/miniflare.md)に記す。

| 項目 | 内容 |
| --- | --- |
| 実行日 | 2026-12-29 |
| 対象 | 基点 `17aeb05` へ加えた無効化の変更 |
| 環境 | Linux x64、Node.js 24.24.0、Miniflare 5.20261019.2-beta |
| 方法 | ループバックだけを有効にしたネットワーク名前空間で実行し、ファイル操作と接続のシステムコールを記録した |

## 結果

| 対象 | 結果 |
| --- | --- |
| HTTP 署名の workerd 検査 | 成功 |
| ゲスト登録の鍵所持証明の検査（`startWorkerd` を使用） | 成功 |
| `NODE_ENV` を `development` にした Vitest の 4 ファイル | 27 件成功 |
| Broker の `dev` | Console の HTML とマニフェストが 200 を返した |

- いずれの記録にも、`cf.json` の参照と取得先ホストへの接続試行はなかった。
- 型検査が成功した。
- この時点で、リポジトリに `request.cf` を参照する処理はなかった。

## 制限と未確認の範囲

- `dev` の検査では、隔離環境で pnpm が依存の照会を始めて停止した。そのため Console のビルドと `cf dev` を直接実行し、`cf dev` が呼ぶ pnpm を Vite の直接起動に置き換えた。`pnpm run dev` 全体の起動は確認していない。
- `dev` では、別の計測用ホスト `sparrow.cloudflare.com` の名前解決が試みられた。この変更は `cf.json` の取得だけを止め、開発ツールのほかの通信は止めない。
- 変更前の状態で取得が起きることは、実行せずにソースコードの分岐から判断した。
- `pnpm run check` の全体と、`startWorkerd` を使うほかのスクリプトは実行していない。
- すでに作られたキャッシュは削除していない。
