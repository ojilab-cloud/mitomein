# Broker の署名付きセッション経路の検査（2026-12-13）

[観測記録](../README.md)

判定基準は [Broker の署名付きセッション経路の検査](../../verification/testing/local-checks.html#signed-session-route)が定める。

| 項目 | 内容 |
| --- | --- |
| 実行日 | 2026-12-13 |
| 対象 | `pnpm exec vitest run apps/broker/test/signature.test.ts apps/broker/test/signature-workerd.test.ts`。原文は対象コミットを記録していない |
| 環境 | Node.js 26.12.1、pnpm 11.25.0、Miniflare 5.20261019.2-beta、workerd 1.20261019.1 |
| 設定 | 検査 Worker と本番の配布設定に `webcrypto_modern_algorithms` を明示 |
| 種別 | ローカルの合成環境。外部サービス、実秘密、デプロイは不使用 |

## 結果

Node の検査と workerd の検査がともに成功した。

## 未確認の範囲

この時点では、ログインと鍵の結び付けを確認していない。その後は [CLI と workerd の統合検査](../../verification/testing/local-checks.html#cli-workerd-integration)が扱う。配備先の D1、設定、実環境での動作は、その環境の記録で別に確認する。
