# Broker と Console のローカル統合検査（2026-12-13）

[観測記録](../README.md)

判定基準は [Broker と Console のローカル統合検査](../../verification/testing/local-checks.html#broker-console-integration)が定める。

| 項目 | 内容 |
| --- | --- |
| 実行日 | 2026-12-13 |
| 対象 | `6c0a754c1d2cb489608325cfe69b0807019704ea7a05814c1ff137c9218f077e` の `pnpm exec vitest run apps/broker/test/e2e/broker.test.ts` |
| 環境 | Linux x64、Node.js 26.12.1、pnpm 11.25.0、Miniflare 5.20261019.2-beta、workerd 1.20261019.1 |
| 設定 | compatibilityDate 2026-10-01、`webcrypto_modern_algorithms` フラグ |
| 種別 | ローカルの合成環境。OP は擬似サービス。実サービス、秘密、デプロイは不使用 |

## 結果

- 統合検査の全手順が成功した。
- OIDC、申請、Console 判断、試験補助、署名 workerd の関連検査を合わせて、8 ファイルの 187 テスト、依存境界検査、型検査が成功した。
- Console の認可コードフローと Cookie によるセッション照会、署名付き Permit、Console の実際の解析関数による一覧・詳細・承認、承認後の署名付き照会を確認した。
- 古いハッシュは 409、同じ委譲権限を持つ別人は 404、Origin 欠落は 403 となり、申請は pending のままで Grant は増えなかった。
- 同一 nonce の並行再送 8 件のうち 1 件だけ受理された。
- 承認、拒否、取り消しの競合は 1 件だけが成功した。勝者が承認なら Grant は 1 件、それ以外なら 0 件だった。承認だけの並行送信でも、1 件の Grant だけが永続化された。
- 拒否後の承認と、GitHub 解決失敗からの Grant 作成を防いだ。
- 未設定の本番依存は、登録済みの全 API で 503、healthz で 200 を返した。

## 検出した問題と修正

初回の実行で workerd の fetch 互換性の問題を検出した。OIDC クライアントで manual redirect モードと正しいグローバル receiver を指定するように修正した。fetch 自体は置き換えていない。

- Discovery、token、JWKS の各応答のリダイレクト拒否を workerd で確認した。Node の擬似エンドポイントでは、各経路の全 3xx ステータスを拒否した。
- Worker の外向き通信を OP だけに限定した。許可しない宛先への検査用要求も outbound service 内で拒否した。
- 検査クライアントの dispatchFetch にも manual モードを明示した。開発途中にこの指定がなく、302 を追跡した Node が `op.test` の DNS 解決を試みて ENOTFOUND になったためである。
- 修正後の成功した実行は、OP の認可操作も Node 内の擬似サービスへ直接渡し、外部への追跡を行わなかった。

## 未確認の範囲

指定版の Node.js 24.24.0、実 OP、GitHub App、リモートの D1 と Workers、ブラウザ操作、H1/H3/H6 の管理手段、Credential の発行と失効、全体の `pnpm run check` は、この実行では確認していない。「H1/H3/H6」は原文の表記であり、現行の文書に定義がない。
