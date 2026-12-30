# 認証用の標準パッケージを移植した時点の検査

[観測記録](../README.md)

判定基準は[標準パッケージの部品単位の検査](../../verification/testing/local-checks.html#standard-packages)が定める。

| 項目 | 内容 |
| --- | --- |
| 実行日 | 原文は実行日を記録していない。jws、pkce、oidc-discovery を移植した時点 |
| 対象 | [OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages)から取り込んだ jws、pkce、oidc-discovery。Mitomein 側の対象コミットは原文に記録がない |
| 環境 | Node.js 26.12.1、pnpm 11.25.0 |
| 種別 | ローカルの部品単位の検査。ネットワークと実サービスは不使用 |

## 結果

次の三つが成功した。

- `pnpm exec vitest run packages/jws/test packages/pkce/test packages/oidc-discovery/test`
- `pnpm run typecheck`
- `pnpm run check:boundaries`

## 未確認の範囲

指定版の Node.js 24.24.0 での確認と、全体の `pnpm run check` は、この時点では行っていない。原文は統合時に行うとしている。Google OP と GitHub との実環境での互換性は確認していない。
