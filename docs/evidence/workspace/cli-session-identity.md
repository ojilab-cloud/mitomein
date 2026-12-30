# CLI Session の同一性と委譲非継承の検査（コミット 09314ef）

[観測記録](../README.md)

判定基準は [CLI Session の同一性と委譲非継承の検査](../../verification/testing/local-checks.html#cli-session-identity)が定める。

| 項目 | 内容 |
| --- | --- |
| 実行日 | 原文は実行日を記録していない |
| 対象 | コミット `09314ef152c7aea5638fbf417df7350962c63cf5` の `scripts/check-cli-session-identity.mjs` |
| 環境 | Linux x64、Node.js 24.24.0、pnpm 11.25.0、Rust 1.99.0-nightly（12c36e253）、固定版の Miniflare と workerd |
| 種別 | ローカルの合成環境。実 CLI を Broker、workerd、D1 に試験専用 HTTPS で接続。公開設定と秘密にはアクセスしていない |

## 結果

- 検査スクリプトが成功した。
- 同じ保存名で再ログインした新しいセッションは、旧 Session 限定の Policy では Deny になった。本人が全 CLI 向けの Policy を作成すると発行可能になった。
- 合成の旧鍵のコピーを使った要求と、Console API で失効した新しいセッションの要求を Broker が拒否した。どちらも新たな Grant、発行、子プロセスの起動がなかった。
- Policy が有効なままでも、セッションの失効が優先した。
- 構文検査、依存境界検査、既存の再利用 12 シナリオ、Broker のログイン・委譲関連 4 ファイル 81 テストも成功した。

## 未確認の範囲

実 OP、実 GitHub での発行とトークン失効、リモートの Workers と D1、端末の隔離は確認していない。
