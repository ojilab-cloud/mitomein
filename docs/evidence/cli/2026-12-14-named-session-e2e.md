# 名前付きセッションのローカル HTTPS E2E（2026-12-14）

[観測記録](../README.md) · [判定基準：実バイナリによるローカル HTTPS E2E](../../verification/cli/index.html#binary-e2e)

`mitomein login`・`run --session`・`logout` を、実バイナリと試験専用 TLS、合成サービスで実行した記録である。移行元は `docs/mvp/cli-session.md`（`9fa28f6` 時点）である。

## 記録

| 項目 | 内容 |
| --- | --- |
| 実行した日付 | 2026-12-14（UTC） |
| 対象のコミット | `573d3bd35f60f57195d4d489aeaac7773cc7ed45` |
| 実行した検査 | `cargo test --offline --locked -p mitomein` と `pnpm run test:cli:session`（`scripts/check-cli-session.mjs`） |
| 実行環境 | Linux x64、Node.js `24.24.0`、pnpm `11.25.0`、Rust `1.94.0`、Miniflare `5.20261019.2-beta`、workerd `1.20261019.1` |
| 構成 | `fixtures/tls/` の試験用 CA とループバック HTTPS 中継、ローカル workerd/D1、メモリー内の偽 OP と偽 GitHub、ビルドした実バイナリ |
| 結果 | `cargo test` は `apps/cli/tests/command.rs`（8 件）を含む単体・結合テストが通過した。`test:cli:session` は次の 12 の筋書きを確認した |

## 確認した筋書き

1. 単独の `mitomein login` が `0700`/`0600` で記録を保存し、Grant と発行を起こさず、Human/Workload Session 各 1 件だけを作成した。ペアリング期限と保存セッション期限は一致しなかった。
2. 連続した 2 回の `run --session` が、新規ペアリングとログアウトを行わずに同じ Workload Session を再利用し、`remains until` を出力した。
3. 並行して起動した 2 本の `run --session` が、同じ記録から 2 件の発行を受けた。
4. `--session` なしの一回完結 `mitomein run` が、自身のセッションだけをログアウトし、既存記録のバイト列、更新時刻、inode を変えなかった。
5. PEM 内容または `brokerOrigin` の不一致で、通信前に終了コード `2` になった。
6. 記録権限 `0644` と `XDG_RUNTIME_DIR` 未設定で、通信前かつペアリング前に終了コード `2` になった。
7. 同名での再 `login` により鍵が更新され、旧 CLI Human Session の取り消しが確認された。
8. `mitomein logout` でローカル削除とリモート取り消しが行われ、直後の `run --session` は通信せず終了コード `3` になった。
9. Broker 側の時計だけを進めた期限切れで実行を止め（終了コード `4`）、記録を削除した。
10. 通常の `login` で元の `expiresAt` を Broker の記録と照合した後、合成したローカル記録の期限欄だけを過去の時刻へ書き換え、CLI 側の時計による期限切れ拒否（通信なし、終了コード `3`、記録削除）を確認した。Broker 側の期限切れは筋書き 9 で独立に確認した。
11. Console での拒否時に終了コード `3` となり、記録も Workload Session も残らなかった。
12. 確認対象の全 D1 アプリケーション表、記録以外の全ファイル、両ストリームに、seed、トークン、確認コード（ペアリング時の `Code:` 行を除く）が残らず、CLI 要求に Cookie が付かなかった。

## 未確認の範囲

この記録は、当時の試験専用 TLS と合成サービスによるオフライン検査である。現在の本番エントリーポイントにはペアリングと署名付き経路が接続され、有効期間の選択も実装済みだが、この記録だけでは配備先の設定と実サービスの検証完了を示さない。[MVP の完了条件](../../verification/mvp/index.html)と配備先の検証記録は別に確認する。

同じ保存名での再ログインによる委譲の非継承は、[CLI Session の同一性の記録](../workspace/cli-session-identity.md)にある。
