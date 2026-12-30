# @mitomein/http-message-signatures

HTTP Message Signatures（[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html)）の検証側の部品を提供する標準パッケージ。署名の選択、署名基底の再構築、ML-DSA-65 と ecdsa-p384-sha384 の署名検証を扱う。

採用する規格の範囲は [Workload の署名規格](../../docs/contracts/cryptography/index.html#workload-signature-standards)、Broker が要求に課す検証は[セッション中の要求の検証](../../docs/contracts/workload/index.html#request-verification)が定める。

## 提供する範囲

公開 API は [src/index.ts](src/index.ts) が export する。

[src/http-message-signatures.ts](src/http-message-signatures.ts) は、方式に依存しない部品と ECDSA の検証を定義する。

- `selectSignature` は、解析済みの `Signature-Input` と `Signature` から同じラベルの署名を取り出す。どちらかにラベルがない場合、`Signature-Input` のメンバーが Inner List でない場合、`Signature` のメンバーが Byte Sequence でない場合は `undefined` を返す。
- `signatureBase` は、受信した要求から署名基底を組み立てる（RFC 9421 §2.5）。派生コンポーネントは `@method`、`@target-uri`、`@authority` に対応し、それ以外の名前は HTTP フィールドとして読む。`@target-uri` には受信した URL の文字列をそのまま使う。URL が絶対 URL でない場合と、対象のフィールドがない場合は `undefined` を返す。
- `verifyEcdsaP384Sha384` は、ecdsa-p384-sha384 の署名を検証する（§3.3.5）。署名が 96 バイトでない場合と、鍵が ECDSA P-384 の公開鍵でない場合は `false` を返す。

[src/ml-dsa-65.ts](src/ml-dsa-65.ts) は ML-DSA-65 の検証を定義する。

- `verifyMlDsa65` は、[FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) の pure ML-DSA-65 を Web Crypto で検証する。context の既定値は空である。署名が 3309 バイトでない場合、鍵が ML-DSA-65 の公開鍵でない場合、context が 255 バイトを超える場合、実行環境が例外を出した場合は `false` を返す。
- `verifyMlDsa65Request` は、HTTP 要求の署名を検証する。`alg` パラメーターがちょうど一つあり、その値が文字列 `ml-dsa-65` であることを確認する。署名対象は、パラメーターのない `@method`、`@target-uri`、`@authority` と小文字の HTTP フィールド名に限り、重複を拒否する。そのうえで基底を再構築し、空の context で検証する。空の context は [C2SP httpsig-pq v1.0.1](https://github.com/C2SP/C2SP/blob/httpsig-pq/v1.0.1/httpsig-pq.md) の要求である。

検証関数は不正な入力や不適合な鍵を例外にせず `false` を返す。方式は検証側が渡す鍵で決まり、要求の内容からは選ばない。

## 保証しない範囲

これらの関数だけでは要求を認証できない。信頼する鍵の解決、必須とする署名対象、`keyid` と `tag`、時刻と有効期間、本文とダイジェストの照合、再送の防止は呼び出し側が確認する。署名の生成、上記以外の派生コンポーネント、コンポーネントのパラメーターは扱わない。

`verifyEcdsaP384Sha384` は移植元の既存テストとの互換性のために残している。`verifyMlDsa65Request` からは呼ばず、Broker の署名経路でも使わない。

ML-DSA-65 は実行環境の Web Crypto に依存する。対応していない環境では検証が `false` になり、別の方式や実装で代替しない。

## 依存と利用元

実行時の依存は `@mitomein/structured-fields` だけである。テストは `@mitomein/jwk-thumbprint` と `@mitomein/digest-fields` のソースも相対パスで読み込む。

Broker（`apps/broker`）が利用する。[要求署名の検証](../../apps/broker/src/http/signature.ts)は `selectSignature` と `verifyMlDsa65Request` を使う。製品に未導入の DA 経路の[一回交換](../../apps/broker/src/domain/da-exchange.ts)は `verifyMlDsa65` を使う。

`package.json` の `mitomein.kind` は `standard` である。標準パッケージは、ほかの標準パッケージと Web 標準 API にだけ依存する。この方針は[標準規格の実装を共有する範囲](../../docs/architecture/platform/index.html#shared-standard-packages)が定める。[依存境界検査](../../scripts/check-boundaries.mjs)は、実行時依存が workspace 内の標準パッケージに限られることと、`src` が宣言した依存の外やテストコードを import しないことを確認する。`src` の型検査は ES2024 と WebWorker の型定義だけを読み込む。

## 検証

- [test/http-message-signatures.test.ts](test/http-message-signatures.test.ts) は、RFC 9421 Appendix B.2 のうちこのパッケージが導出できるコンポーネントだけを使う B.2.1 と B.2.5 の署名基底を再現する。署名を選択できない入力、基底を導出できない入力、実行時に生成した鍵による ECDSA の受理と拒否も確認する。
- [test/ml-dsa-65.test.ts](test/ml-dsa-65.test.ts) は、NIST ACVP の sigVer ベクター 15 件の結果が期待値と一致することを確認する。受理される 3 件は空でない context を使うため、空の context では失敗することも確認する。空の context による HTTP 署名の受理は、実行時に生成した鍵で確認する。メソッド、URL、フィールド、署名、鍵の改変、長さの異なる署名、秘密鍵の指定、`alg` の欠落と別の値、空でない context、別方式の鍵、未対応のコンポーネント、実行環境の検証失敗をすべて拒否することも確認する。このテストは実行環境の ML-DSA 対応を必須とし、未対応の環境でスキップしない。
- [test/interop.ts](test/interop.ts) は、Rust の `mitomein-httpsig` が生成した[共有フィクスチャ](../../fixtures/httpsig/README.md)を検証する。[test/interop.test.ts](test/interop.test.ts) は Node で、[test/interop-worker.ts](test/interop-worker.ts) は `pnpm run test:httpsig:workerd` が起動するローカル workerd で同じ検証を実行する。Node での成功を workerd の対応の証拠として扱わない。workerd の設定と判定は[ローカル workerd での HTTP 署名](../../docs/verification/testing/local-checks.html#httpsig-workerd)が定める。

これらは部品の検証であり、セッション、時刻、再送の確認を含む認証全体の完了を示さない。

リポジトリのルートで `pnpm exec vitest run packages/http-message-signatures/test` と `pnpm --filter @mitomein/http-message-signatures run typecheck` を実行する。準備と共通検査は[開発手順](../../CONTRIBUTING.md)に従う。標準パッケージを横断する検査の範囲は[標準パッケージの検査](../../docs/verification/testing/local-checks.html#standard-packages)が定める。

## 第三者の素材

`test/acvp/ml-dsa-65-sigver.json` は、NIST ACVP-Server の固定コミットから抽出した ML-DSA-65 の検証ベクターである。抽出した項目と期待値は [test/acvp/README.md](test/acvp/README.md) に記録している。2026-12-30 に、15 件の値と期待値が同じコミットの原本と一致することを確認した。

このベクターには [NIST の通知全文](../../fixtures/httpsig/acvp/LICENSE.md)が適用される。Mitomein の MIT-0 ライセンスで置き換えない。

## 来歴

[OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages/http-message-signatures)から、RFC 9421 の実装と既存テストを取り込んだ。取り込んだ実装とテストで変更したのは import の名前空間だけである。`package.json` の名前空間、分類用メタデータ、ライセンス表記と、共通設定を継承する `tsconfig.json` も変更した。

Mitomein で追加したのは、ML-DSA-65 の検証（`src/ml-dsa-65.ts` とその export）、ACVP ベクターとそのテスト、Rust の共有フィクスチャとの相互運用検査である。
