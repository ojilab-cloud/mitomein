# 環境に依存しない配布アーカイブ

[MVP](README.md) · [本番設定とデプロイ](deploy.md) · [開発環境と検証](engineering.md)

`pnpm run release:bundle` は Console と Broker をビルドし、無圧縮の `dist/release.tar` を作ります。ビルド担当に Cloudflare アカウント、D1、ドメイン、Secrets Store の値や秘密は不要です。反映担当は展開後の JSON に非秘密の環境設定を加え、Worker と Console を再ビルドせずに配布できます。署名・公開ワークフローはこの生成処理の対象外で、[GitHub Release とビルド来歴](release.md)で扱います。

## 生成の前提

リポジトリの指定版 Node.js、pnpm と lockfile の依存、および GNU tar を使います。依存は `pnpm install --frozen-lockfile --ignore-scripts` で準備します。リリース対象のクリーンなチェックアウトで `pnpm run check` を成功させてください。対象コミットと検査結果はアーカイブの外に記録します。

生成処理は毎回通常の production build を実行します。既存の環境別 build を梱包せず、子プロセスへ渡す環境を PATH、HOME と固定の CI・telemetry・locale・timezone 設定だけに限定します。ルート、`apps/console`、`apps/broker` の `.env`・`.env.*`・`.dev.vars`・`.dev.vars.*` は、内容を読まずに拒否します。秘密を用意してから除去する運用ではなく、最初から秘密のないチェックアウトで生成します。

生成に成功すると `dist/release.tar` を原子的に置き換えます。過去の成果物を保持する場合は先に退避します。`pnpm run test:release` と、それを含む `pnpm run check` も、このパスのアーカイブを再生成します。

## tar の契約

アーカイブの形式は ustar です。先頭の `./`、絶対パス、空のパス要素、`.`、`..`、逆斜線、制御文字を含みません。各パスは ASCII の英数字、`_`、`-`、`.`、`/` のみで、100 バイト以内です。将来の形式変更で追加モジュールが必要になった場合は、収録条件と試験を先に更新します。

| 相対パス | 内容 |
| --- | --- |
| `.cloudflare/output/v0/config.json` | cf Build Output v0 の production context。accountId は未設定 |
| `.cloudflare/output/v0/workers/default/worker.config.json` | 環境に依存しない Worker 設定 |
| `.cloudflare/output/v0/workers/default/bundle/index.js` | ビルド済み Worker の単一 ES module |
| `.cloudflare/output/v0/workers/default/assets/index.html` | Console の HTML |
| 同じ assets 階層の `_headers`、`manifest.webmanifest`、`seal.svg` | 配信ヘッダー、manifest、アイコン |
| 同じ assets 階層の `assets/index-<hash>.js` と `assets/index-<hash>.css` | Console の生成済み JavaScript と CSS |
| `migrations/NNNN_<name>.sql` | 番号付き D1 migration。番号重複と想定外のファイル名は拒否 |

収録対象はこの表に限ります。生成物の source map と Vite manifest、ソース、パッケージ定義、資格情報、文書は同梱しません。cf 1.0.0-beta.21 の prebuilt dry run に追加ファイルは不要です。

Console の public 入力を固定の 3 ファイルに限定します。収録入力ファイルとその親ディレクトリの symlink、入力の hardlink・特殊ファイルを拒否し、ステージには内容を通常ファイルとしてコピーします。tar はディレクトリエントリーを追加せず、通常ファイルだけを名前順に収録します。展開時に必要なディレクトリが作られます。uid・gid と mtime は 0、ファイルモードは 0644 です。実行時刻、入力の mtime、列挙順、呼び出し元の TAR_OPTIONS はアーカイブに反映しません。同じソースと依存から同じ出力になる範囲を検査し、異なるツールチェーン間の再現性は保証しません。

アーカイブ全体は 128 MiB 以下、エントリー数は 10000 以下です。上限や許可条件に違反すると生成に失敗します。受領側も内容と出所を確認し、空の専用ディレクトリに展開してください。ファイル名の安全性だけでは成果物の真正性は保証できません。

## 再ビルドしない反映

反映担当は [本番設定の手順](deploy.md)に従い、Human が認めたアカウント、権限、期限、秘密の受領者、公開経路と復旧手段を先に確認します。アーカイブには DB、text vars、Secrets Store、Queue、HTTP 公開経路がなく、このままでは認証・発行の必要設定が揃いません。scheduled trigger `*/5 * * * *`、`workersDev: false`、`previewUrls: false` と互換性設定は維持します。

1. 内容と出所を確認した `release.tar` を空の作業ディレクトリへ `tar --extract --file <release.tarの絶対パス> --directory <作業ディレクトリ>` で展開します。
2. 作業ディレクトリの `.cloudflare/output/v0/config.json` のルートに、承認された `accountId` を設定します。`buildContext` は変更せず production のまま使います。
3. `workers/default/worker.config.json` のルートに `env` オブジェクトを加えます。各プロパティ名が binding 名です。cf 設定の名前と型を使い、DB は `type` が `d1`、`id` が承認された UUID、text vars は `type` が `text`、`value` が非秘密の文字列です。Secrets Store は `type` が `secrets-store-secret`、`storeId` と `secretName` が承認済みの参照です。秘密本体は書きません。
4. 採用する機能の必須 binding と Queue producer・consumer は、[本番設定](deploy.md)と [Webhook 手順](github-webhook.md)に揃えます。環境変数を export するだけでは prebuilt JSON に反映されません。公開経路の管理元を重複させず、Worker 名を変える場合は関連リソースとの対応も確認します。
5. 指定版 cf CLI を別途用意し、展開先をカレントディレクトリとして `cf deploy --prebuilt --dry-run --no-provision` を実行します。リポジトリ、TypeScript 設定、pnpm install や build は不要です。`--mode` は付けません。ビルド時の production context と異なるモードを渡すと cf が拒否します。
6. 同じ cf CLI で `cf d1 migrations list <D1のUUID> --dir migrations`、続いて承認済みの時期に `cf d1 migrations apply <D1のUUID> --dir migrations` を実行し、再度 list で未適用がないことを確認します。これらはリモート書き込みを伴います。ローカル検証では必ず合成 UUID と `--local --persist-to <使い捨てディレクトリ>` を加えます。
7. Secrets Store への登録と JSON の確認を済ませ、反映が承認されたら同じ展開先で `cf deploy --prebuilt --no-provision` を実行します。アーカイブ、変更後の非秘密 JSON、対象コミット、反映版と実行者を記録します。秘密は別経路で管理します。

環境別モードを使う従来のソースビルドと、この手順は併用しません。展開先で build を実行すると検証済みの Worker とアセットを置き換えるおそれがあります。D1・Secrets・経路・cron の反映後確認と復旧は [デプロイ手順](deploy.md)に従います。

## CI の証拠と未確認範囲

`pnpm run check` は `test:release` を実行します。検証は環境変数に異なる合成の混入検出値を置いた二回の build で、実際の tar のバイト一致と環境値・チェックアウトパスの非混入を確認します。収録対象・型・上限と危険な入力の拒否は生成処理が強制し、その内部関数や定数をテストで再定義しません。`check` は二回目の build 出力を後続の `check:deploy` に使い、通常の build を別途繰り返しません。

生成した tar を使い捨て領域へ展開し、ソースと設定ファイルを追加せず cf prebuilt dry run を行います。次に合成 accountId・D1・text・Secrets Store 参照だけを JSON へ加え、再ビルドなしで同じ検査を行います。cf プロセスの fetch と TCP 接続を拒否し、実秘密やリモート操作は使いません。この検証は受領後の構成形式を確認するもので、実環境の権限、Store 参照、DNS・証明書、D1 の適用、実ログインや GitHub 発行の成功を保証しません。
