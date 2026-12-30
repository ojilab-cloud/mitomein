# デプロイ手順のオフライン確認（2026-12-13）

[観測記録](../README.md)

判定基準は[check:deploy と dry run が示す範囲](../../verification/deploy/index.html#check-deploy-scope)と[ローカルでのマイグレーション検証](../../verification/deploy/index.html#local-migration-check)が定める。ローカルの合成環境での結果であり、実秘密の取得とリモート操作は行っていない。

2026-12-13 に基点 `ff40850a540e980c53312975719a263d912debb9475a29939c9a052d39f75d16` 上で確認した。環境は Linux x64、Node.js 26.12.1、pnpm 11.25.0、cf 1.0.0-beta.21 である。D1 の create・migrations list/apply・raw と prebuilt deploy のヘルプで、本文の引数・オプションを確認した。

ルートから `pnpm exec cf d1 migrations apply <合成UUID> --dir apps/broker/src/store/migrations --local --persist-to .cf/runbook-state` を実行し、0001〜0005 の全 5 件が成功した。同じ引数の `migrations list` は空、再度の `migrations apply` も空で、再適用されなかった。この状態は本番と分離した使い捨てデータである。

同じ UUID とローカル指定で `pnpm exec cf d1 raw` の `--sql` に既存ハーネスの `schemaQuery` を渡し、別のローカル D1 に `test/support/migrations.ts` の `applyD1Migrations` で適用したスキーマと比較した。CLI だけが追加する `d1_migrations` を除き、表・索引・トリガーの名前、種別、SQL の全 65 オブジェクトが一致した。ハーネスと同じ Miniflare 5.20261019.2-beta、workerd 1.20261019.1 を使い、外向き通信を拒否している。

同じ環境で `pnpm run check` が成功し、37 ファイル・3098 テスト、Rust のフォーマット・Clippy・テスト・ビルド、CLI/workerd 検査、配布物のビルドと dry run を通過した。さらに `pnpm --filter @mitomein/broker exec cf deploy --prebuilt --dry-run --no-provision` が成功し、boolean オプションの無効化も確認した。出力の `worker.config.json` に scheduled trigger が残ることも確認している。

ヘルプと dry run の確認は実アカウントの権限や API の成功を保証しない。指定版 Node.js、リモート D1/Workers、Secrets の反映、DNS・証明書・経路、cron の配信、実 OP/GitHub、復旧手順は未確認である。
