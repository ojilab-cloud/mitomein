# HTTP 署名の共有フィクスチャ

[検証と crate 選定](../../crates/mitomein-httpsig/README.md#暗号実装の選定) · [TypeScript の検証部品](../../packages/http-message-signatures/README.md) · [暗号規格](../../docs/contracts/cryptography/index.html#workload-signature-standards)

## 要求と署名

`requests.json` は Rust と TypeScript の相互運用に使う入力です。公開されたテスト専用 seed、AKP、Thumbprint と、要求ごとの本文、Signature-Input、Content-Digest、署名基底、署名を含みます。seed を実運用に使わないでください。

正常系は GET、POST、空の本文の POST の 3 件です。異常系は POST のメソッド、送信先、本文、署名、keyid、alg を一つずつ改変した 6 件です。`signatureBase` は受信した署名対象から構築する期待値です。本文改変のケースだけは Content-Digest を変更しないため、本文と digest の照合で拒否します。ほかのケースは署名またはプロファイルの照合で拒否します。

リポジトリのルートで `cargo run --locked -q -p mitomein-httpsig --example generate-fixtures > fixtures/httpsig/requests.json` を実行すると再生成できます。`cargo test --locked -p mitomein-httpsig` は、再生成した JSON が格納済みのファイルとバイト単位で一致することと、改変の拒否を確認します。署名は pure ML-DSA-65、context は空、乱数入力はゼロの決定的モードです。

検証側は格納された署名基底をそのまま信頼せず、実際の要求と Signature-Input から再構築します。要求全体の受理には、別途、セッション、時刻、有効期間、再送の確認が必要です。日時は固定されたテスト値であり、有効期間の運用上の既定値ではありません。

## ACVP

抽出したベクターには、[NIST ACVP の通知全文](acvp/LICENSE.md)が適用されます。Mitomein の MIT-0 ライセンスで置き換えるものではありません。

`acvp/keyGen.json` と `acvp/sigVer.json` は [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) の `internalProjection.json` から抽出しています。出典コミットは `c719d09ba78c58c8a2083f0967c23fafb2e088bc` です。各 JSON に出典 URL と抽出前のファイルの SHA-256 を記録しています。

keyGen は ML-DSA-65 の全 25 件を含み、公開鍵と展開済み秘密鍵を照合します。sigVer は ML-DSA-65 の external/pure グループ全 15 件を含み、指定された context で有効・無効を照合します。このグループには空でない context も含まれます。HTTP 署名用の API は context を空に固定し、ACVP テストは暗号実装の API を直接使います。HashML-DSA、internal、externalMu、他のパラメーター集合は対象外です。

`python3 scripts/fetch-httpsig-acvp.py` で同じコミットから同じグループを再取得できます。抽出したグループ内のフィールドは変更していません。公開テスト用の秘密鍵は既知の値であり、実環境の資格情報は含まれません。

## TypeScript とローカル workerd での検証

`pnpm exec vitest run packages/http-message-signatures/test/interop.test.ts` は Node の Web Crypto で検証します。`pnpm exec vitest run apps/broker/test/signature-workerd.test.ts` は、Miniflare が起動する workerd の Web Crypto で Broker の署名検証を実行します。どちらもルートから実行し、先に `pnpm install --frozen-lockfile --ignore-scripts` で固定版をインストールします。

どちらの検査も、正常系 3 件の受理と改変 6 件の拒否を確認します。Node の検査では、AKP Thumbprint、再構築した署名基底、本文の SHA-256 も個別に照合します。keyid の改変とは別に、異なる ML-DSA-65 公開鍵でも署名が失敗することを確認します。本文だけの改変では、署名が有効なまま本文と digest の照合が失敗することも検査します。

workerd の設定と制約は[Broker の署名付きセッション経路の検査](../../docs/verification/testing/local-checks.html#signed-session-route)、実行結果は [2026-12-13 の記録](../../docs/evidence/workspace/2026-12-13-signed-session-route.md)に記録しています。実行時に ML-DSA が使えない場合は失敗し、スキップや別方式で代用しません。Node での成功を workerd の対応の証拠として扱いません。

## 未確認の範囲

これは保存済みの Rust 出力と TypeScript の相互運用検査です。公開 API の経路、実際の CLI から送信する要求、Broker のセッション、時刻制限、nonce の消費、再送、デプロイ先での検証は含みません。MVP の署名・改変検出条件に向けた部品の証拠であり、認証全体の完了を示しません。
