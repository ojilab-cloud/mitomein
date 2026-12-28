# Console のブラウザ検証記録

[Console](README.md) · [MVP の完了条件](../../docs/mvp/acceptance.md)

## 対象と環境

2026-12-28 に、Issue #95 の主要操作を Linux x64（Ubuntu 22.04、カーネル 6.8.0-1077-azure）、Node.js 24.24.0、pnpm 11.25.0、Playwright Core 1.66.0 で検証しました。対象の Console 本体は `a7bd9a9da24a55f5b2343c16b84eeb77d50e9728` です。本検証では本体、Broker、認証設定を変更していません。

既存の Chrome 検査を共通化し、同じビルド済み HTML・JavaScript・CSS・CSP に対して各エンジンを実行します。API とログイン後の復帰だけを合成し、それ以外の要求は遮断します。合成サーバーの状態と POST 件数はページ移動をまたいで保持するため、通常遷移や再読み込みによる二重送信も検出できます。

| 実行環境 | 配布元 | 結果 |
| --- | --- | --- |
| Google Chrome 159.0.8154.58 | 既設の Google Chrome、`/opt/google/chrome/chrome` | 全シナリオ成功 |
| Firefox 162.0、Playwright build 1586 | Playwright 公式 CDN、`firefox/1586/firefox-ubuntu-22.04.zip` | 全シナリオ成功 |
| WebKit 27.2、Playwright build 2405 | Playwright 公式 CDN、`webkit/2405/webkit-ubuntu-22.04.zip` | 全シナリオ成功 |
| macOS / iOS の Safari 実機 | この Linux 環境では実行不可 | 未確認 |

各エンジンで全 15 シナリオが成功しました。三つとも Navigation API を備えているため、非対応時の標準遷移は API を明示的に無効化して確認しました。

WebKit の User-Agent に Safari や macOS の文字列が含まれていても、実行したのは Linux 用の Playwright WebKit です。Safari 実機の結果には含めません。

## 検査する操作

- 概要から申請詳細を開き、判断に必要な影響と本文へのフォーカスを確認します。
- 直リンク、再読み込み、戻る・進むを操作します。Navigation API を明示的に無効化した場合は、標準リンクが別の文書に遷移することも確認します。
- 未ログインの申請と CLI ログインの直リンクから、ログインボタンを経て対象に復帰します。保存した対象が一度だけ消費され、再読み込みで判断を再送しないことを確認します。認証の成功と復帰先への遷移はローカルで合成します。
- Shadow DOM 内の標準 dialog の名前、フォームのラベル、Tab / Shift+Tab、Escape、閉じるボタン、起点へのフォーカス復帰を確認します。
- Permission Set と Policy を入力して保存し、送信された値を期待値と照合します。未保存の編集と Drawer の開閉は POST を発生させません。
- 承認、拒否、組織連携と本人連携の解除、Policy と Permission Set の作成後に履歴を移動し、POST 件数が増えないことを確認します。
- 400・409・503 の変更失敗、読み取り失敗と明示的な再取得、空の一覧、401 の未認証表示を確認します。表示復帰のイベントだけでは読み取りや変更を自動再送しません。
- 1365×900、390×844、320×700 の各 viewport で主要操作を実行します。320 px では `prefers-reduced-motion: reduce` を指定し、Drawer の transition が 0 秒で、フォームが横にはみ出さないことを確認します。

## #58 の追加確認（Chrome）

同日に `3dd5a1e` を基点として、既存の組織解除の操作と合成 API に確認を追加しました。Console 本体と認証設定は変更せず、Chrome 159.0.8154.58 で全15シナリオが成功しました。今回の追加確認は Firefox・WebKit では再実行していません。

1365×900、390×844、320×700 の各画面で、組織名・組織 ID・Installation ID を確認してから解除します。確認を閉じた場合は送信せず、503 の失敗後も自動再送しません。「再取得」で両組織の連携を読み直し、明示的に解除した binding ID だけが消え、別の組織の連携は残ることを確認しました。成功後の再読み込みでも解除状態と別の連携を維持し、変更を再送しません。

ページと popup の HTTP 要求をブラウザコンテキストで捕捉し、合成 API の呼び出しも同一オリジンに限定したまま、GitHub を含む外部要求と認可用 popup が0件で、URL が `/integrations` に留まることを確認しました。結果 JSON の `organizationUnbind` と `externalRequests`、`organization-unbind-confirm-<width>.png` と `organization-unbind-failed-<width>.png` に証拠を残します。実 Broker の認可・監査、実 GitHub、実 Cookie の確認ではありません。

## 再実行と証拠

[README の手順](README.md#ローカルでの検証)に従って Console をビルドし、同じ `browser-shell.mjs` を各 `BROWSER` 値で実行します。ブラウザの取得先は `https://cdn.playwright.dev/` です。結果の JSON にはエンジン、バージョン、Navigation API の有無、各シナリオの結果が入り、画面画像とともに `target/console-shell-browser/<engine>/` に残ります。

この VM では WebKit の不足ライブラリを Ubuntu 公式アーカイブからダウンロードし、Git 管理外の `target/browser-libs/` に `dpkg-deb -x` で展開しました。WebKit のユーザー所有の配布ディレクトリから参照させ、sudo とシステムのライブラリ・設定の変更は行っていません。主なパッケージは libavif13 0.9.3-3、libgstreamer-plugins-bad1.0-0 1.20.3-0ubuntu1.1、libx264-163 2:0.163.3060+git5db6aa6-2build1、libdav1d5 0.9.2-1ubuntu0.1、libgav1-0 0.17.0-1build1、libaom3 3.3.0-1ubuntu0.1、libyuv0 0.0~git20220104.b91df1a-2 です。

WebKit の実行には `PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS=1` を指定しました。未導入のメディア用 GStreamer プラグインによる起動前検査を省くためで、画面検査の assertion を省く設定ではありません。動画や音声の再生は今回の対象外です。通常の再実行では Playwright が要求する OS 依存を備えた環境を使います。

Console の型検査、依存境界検査、全 333 テスト、ビルド、検査スクリプトの構文と差分の空白検査は成功しました。全体の `pnpm run check` は統合担当で実行します。

## #98 Hyper-V ホスト画面（Chrome）

2026-12-28 に、`71814b9810b23b14f6e1bfc2ec5a769a31c45692` を基点として追加した Console 画面を、Linux x64、Node.js 24.24.0、pnpm 11.25.0、Chrome 159.0.8154.58 で検証しました。Console のビルド済み HTML・JavaScript・CSS と CSP を使い、API とホストの署名パケットだけを合成しています。実ホストや Broker には接続していません。

`node apps/console/test/browser-hyperv.mjs` が1280×900、390×900の両方で成功しました。チャレンジ JSON の表示、署名対象の raw 公開点から計算した64桁指紋、独立した空の照合欄、既定 off の確認欄、不一致時の登録拒否を確認しました。パケット変更後の入力・同意の破棄、遅れて完了するハッシュ計算の無効化、二重操作から一度だけ送信すること、解除対象の完全 ID、Escape のキャンセルと起点へのフォーカス復帰、409 後の非再送と再読込後の解除表示も確認しました。パケットの URL・保存領域への非出力、外部要求とページエラーが0件であることを検査し、画像を `target/console-hyperv-browser/` に残しました。

依存境界、全 TypeScript 型検査、Console の全14ファイル368テスト、Console ビルドが成功しました。全体の `pnpm run check` は統合担当で実行します。実署名・チャレンジ消費・本人認可・TPM 保護報告・公開経路・本番接続は、この画面検査では未確認です。

## #140 と Console router の統合

同日に `459d0e8` の統合状態へ router 接続を追加し、Node.js 24.24.0 と pnpm 11.25.0 で依存境界・全型検査、Console 全体と関連 Broker の20ファイル521テストが成功しました。登録確認の既存ローカル D1 検査を handler factory の直接呼び出しから実 router 経由へ変更し、Cookie 認証、CSRF、応答ヘッダー、10 KiB の実バイト上限、不正 JSON、クエリー拒否、UI が使う成功応答を確認しました。既存の router 表の検査でメソッド違いと設定欠落を検査し、CLI ログイン・署名・Console 管理の既存検査も成功しました。検査の二重化はしていません。

ビルド済み Console に対する上記 Chrome の1280 px・390 px検査も再実行して成功しました。ブラウザの API は引き続き合成であり、実 Windows、物理 TPM、公開ネットワーク、本番 D1、配布は検証していません。全体検査と本番反映の判断は統合担当に委ねます。

## 実 Chrome・Console・router・ローカル D1 の登録と解除

同日に `94451c046243a23e622e0bed01571510dac2b729` を Node.js 24.24.0、pnpm 11.25.0、Chrome 159.0.8154.58 の390×900で検証しました。既存のローカル workerd 起動・migration・E2E worker・試験 TLS の fixture を使い、実 router と D1 に、合成した本人と Console セッションだけを保存しました。Console のビルド済みファイルと CSP は workerd が配信し、API 応答をブラウザ側で合成していません。OP と GitHub の binding や応答は用意せず、workerd の外向き要求はすべて拒否しました。

実 Console が発行した challenge から、メモリー内だけの試験用 P-256 鍵で登録 packet を署名しました。Console の指紋表示を独立した計算値と照合し、空の照合欄、既定 off、不一致時の拒否を確認して、キーボードから登録しました。実 router は201を返し、D1 の公開点・本人・未解除状態・challenge 消費と Console セッションを actor とする監査1件を確認しました。再読込後に完全 ID を選び、キャンセルでは送信せず、再度確認してキーボードで解除しました。実 router は200を返し、D1 の解除時刻と監査2件を確認しました。再読込後も解除済みで、登録・解除の POST は各1回でした。

外向き要求、ページエラー、Policy・Grant・発行の作成は0件でした。packet、署名、生 challenge、Cookie 値が D1 の各テーブル、ブラウザの保存領域、URL に残らないことも検査しました。試験用秘密鍵は書き出していません。恒久的なテストは追加せず、検査スクリプトと Vite キャッシュは Git 管理外の `target/` 配下だけに作成し、検証後に削除しました。本番、実ユーザー、実 Windows、物理 TPM、公開ネットワークは使っていません。

## #98 / #150 ゲスト登録の公開 API 結合

`4b22450c752b971f663689ac226b7d57d5a6de5b` の実装を Linux x64、Node.js 24.24.0、pnpm 11.25.0、Chrome 159.0.8154.58 で検証しました。`node scripts/check-console-hyperv-guests.mjs` はビルド済み Console、実 Rust CLI、Broker/workerd、ローカル D1 を接続し、合成 OP の正規 Cookie ログインと、合成の TPM 報告を伴う既存ホスト登録から開始します。ブラウザの API 応答や認証を置き換えず、ホスト鍵は登録時の鍵を使います。Windows サービスの代替となる本番機構は追加していません。

画面から得た7メンバーの challenge JSON を実 CLI がそのまま受理し、合成一時ゲスト鍵で PoP を署名しました。登録先ホストと固定対象、別経路の全桁指紋が不一致なら公開 API が拒否し、正規の PoP と合成ホスト観測では登録が成立しました。対象変更時の packet・確認の破棄、二重操作の単回確定、再読込、解除キャンセル、明示解除、旧 packet 拒否、新 ID の再登録、親解除後の利用不能表示を確認しました。登録前後で Policy・Session・Grant・発行の件数が変わらず、生 challenge と packet が D1、ブラウザ保存領域、URL、検査用の一時保存先に残らないことも確認しました。

対象の型検査と依存境界、公開 Cookie・Origin/CSRF・sole Human・query・宣言長/実バイト数の境界検査、既存ホスト・ゲスト登録と router の関連検査は成功しました。Console 全14ファイル368テストと、既存ホスト画面の実 Chrome 1280 px・390 px 検査も成功しました。全体の `pnpm run check` は実行せず、統合担当に委ねます。実 Windows、TPM、ホストサービス、実 UID と鍵の本人確認、本番の migration 適用・配布は未確認です。

### 固定対象の表示と発行失敗からの回復

`93d126eec24825e7e6c04a0e38fc531e59cfe9f3` を同じ環境で検証しました。`node scripts/check-console-hyperv-guests.mjs` は、70文字を超える VM ID と Workload を使い、固定後の全値が Drawer 内で折り返され、選択した文字列が元の値と一致することを1280 px と390 px で確認します。発行の失敗は、390 px での通信断と、親ホスト解除後に実 Broker が返す409の二通りを発生させました。どちらも Drawer 内の通知が Chrome のアクセシビリティツリーに現れ、入力が残り、発行ボタンにフォーカスが戻りました。通信断の後は、同じ入力のまま再発行できました。409の表示は、一時的な検査で1280 px でも画面内に収まることを確認しました。

Console 全14ファイル369テスト、Console の型検査、依存境界の検査も成功しました。追加した画面テスト1件は、送信先ホストの取り違え、表示の取り違え、確認欄の省略を一時的に加えると、それぞれ失敗しました。この検証では全体の `pnpm run check`、既存ホスト画面の Chrome 検査、スクリーンリーダーの実機確認を実行していません。

## 未確認の範囲

Safari 実機、iOS / macOS のキーボード・タッチ操作、スクリーンリーダーによる読み上げ、OS のアクセシビリティツリーは未確認です。role と名前の検査だけで WCAG 2.2 AA 適合を確認したとは扱いません。

実 Broker、Google Workspace、GitHub、実 OAuth のリダイレクトと Cookie、実ユーザーの認証、実際の戻る・進むキャッシュへの格納と復元は未確認です。履歴操作はブラウザで実行しますが、`pageshow.persisted` に対する非再送の検査は合成イベントを使います。Issue #95 の Safari 実機確認は別途必要です。
