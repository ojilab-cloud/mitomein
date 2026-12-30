# CLI と workerd の統合検査（2026-12-13）

[観測記録](../README.md)

判定基準は [CLI と workerd の統合検査](../../verification/testing/local-checks.html#cli-workerd-integration)が定める。

| 項目 | 内容 |
| --- | --- |
| 実行日 | 2026-12-13 |
| 対象 | 基点 `b2067af24954adfba9ca6a30d15272c864375cdbfb9b6b87ee7fc52033f45f95` へ追加した `pnpm run test:cli:workerd` |
| 環境 | Linux x64、Node.js 26.12.1、pnpm 11.25.0、Rust 1.99.0-nightly（12c36e253）、Miniflare 5.20261019.2-beta、workerd 1.20261019.1 |
| 設定 | compatibilityDate 2026-10-01、`webcrypto_modern_algorithms` フラグ。Rust の driver は Cargo.lock を固定してオフラインでビルド |
| 種別 | ローカルの合成環境。資格情報と失効確認は合成 |

## 結果

- `pnpm run test:cli:workerd` が成功した。
- Permit、Console 承認後の実行、recipient の失効報告、2 回目の取得拒否、拒否後の起動阻止、8 件並行の署名再送、取得応答喪失時の重複発行防止、stdout と D1 のトークン非保存を確認した。
- 同じ環境で `pnpm run check` も成功した。35 ファイル・3061 テスト、Rust のフォーマット・Clippy・テスト、CLI と workerd の検査、ビルドとデプロイの dry run を通過した。

## 未確認の範囲

指定版の Node.js 24.24.0、TLS、本番の CLI Transport、ログイン、実 OP、実 GitHub、リモートの Workers と D1 は検証していない。
