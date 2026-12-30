# Broker 入口の合成と Credential 経路のオフライン検査（2026-12-13）

[観測記録](../README.md)

判定基準は [Credential 経路のオフライン検査](../../verification/testing/local-checks.html#credential-offline)と [Broker 入口の合成と試験部品の分離](../../verification/testing/local-checks.html#broker-entry-composition)が定める。

| 項目 | 内容 |
| --- | --- |
| 実行日 | 2026-12-13 |
| 対象 | 基点 `3a46ff8caaf920d1995e0171cee7f337bc2162b3267ad73eeb0d558df6e10ad9` へ追加した入口の合成 |
| 環境 | Linux x64、Node.js 26.12.1、pnpm 11.25.0 |
| 種別 | ローカルの合成環境。実サービスと実秘密は不使用 |

## 結果

- `pnpm run check` が成功した。
- cf build の出力に `op.test` と `signature-worker` がなかった。
- 出力設定に互換性フラグがあった。
- prebuilt dry run が成功した。

## 未確認の範囲

指定版の Node.js 24.24.0、実 OP、実 D1、リモート Workers では検証していない。
