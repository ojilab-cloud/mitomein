# @mitomein/jws

JWS Compact Serialization（[RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html) §7.1）を Web Crypto で署名し、検証する標準パッケージ。RFC 7515 より狭い厳格なプロファイルだけを扱う。

## 提供する範囲

公開 API は [src/index.ts](src/index.ts) が export し、処理は [src/jws.ts](src/jws.ts)、方式と鍵の型は [src/keys.ts](src/keys.ts) が定義する。

プロファイルは次の三点で RFC 7515 を狭める。トークンが鍵を選ぶ手段と、処理方法を変える手段をなくすためである。

- 署名は一つだけである。
- 保護ヘッダーは `alg`、`kid`、`typ` の三つだけを持つ。
- 方式は `JwsAlgorithm` 型が列挙するものに限り、一つの鍵は一つの方式だけで使う（[RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) §3.1）。

`signJwt` は、鍵の方式と `kid`、指定した `typ` から保護ヘッダーを作り、JSON に直列化した payload に署名する。`createJwsSignature` は署名入力に対する署名だけを計算する。このプロファイルが発行しないヘッダーを持つ RFC のテストベクターを再現するために公開しており、トークンの発行には `signJwt` を使う。

`verifyJws` は未信頼のトークンを検証し、ヘッダーと解析した payload を返す。呼び出し側は、受理する鍵の集合、方式の許可リスト、`typ` を `JwsVerificationOptions` で明示する。次の場合は `InvalidJwsError` で拒否する。

- トークンが `MAX_TOKEN_LENGTH` を超える
- セグメントが三つでない、または正規の base64url でない
- ヘッダーまたは payload が UTF-8 の JSON オブジェクトでない（先頭の BOM を含む）
- ヘッダーまたは payload に、入れ子を含めて重複した JSON メンバーがある
- ヘッダーが `alg`、`kid`、`typ` 以外のメンバーを持つ（`jwk`、`jku`、`x5u`、`crit`、`b64` など）
- `alg` が許可リストにない（`none` と `EdDSA` を含む）
- `kid` に一致する鍵がない、または鍵の方式が `alg` と異なる
- `typ` が完全一致しない
- 署名の長さや鍵の種別が方式に合わない、または署名を検証できない

署名を必要としない検査は暗号処理より先に行う。署名は受信したセグメントのバイト列に対して検証し、再直列化した JSON に対しては検証しない。payload は署名の検証に成功した後にだけ解析する。

ML-DSA-65 は [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) §5 に従い、空の context の pure ML-DSA で署名する。署名は 3309 バイトで、署名と検証には ML-DSA-65 の鍵だけを受け付ける。

## 保証しない範囲

署名の検証に成功しても、issuer、audience、有効期限などのクレームは未検証である。クレームの検証と、信頼する鍵集合の取得・更新は呼び出し側が担う。

どの方式を許可するかは用途ごとに呼び出し側が決める。用途ごとの方式は[署名の用途と信頼する鍵](../../docs/contracts/cryptography/index.html#signature-uses)が定める。Broker の OIDC は Ed25519 と RS256、GitHub App は RS256 に制限している。[提示の試験プロファイル](../../docs/contracts/delegation/authority.html#trial-presentation)と旧試作の[委譲証明 v1](../../docs/contracts/delegation/authority.html#signed-delegation-assertion-v1) は ML-DSA-65 を使うが、用途を区別し、製品の認証方式を拡張しない。

実際の OP や GitHub との互換性は、このパッケージのテストでは確認していない。公開 JWK の型は Ed25519 と RSA だけを定義する。

## 依存と利用元

実行時の依存は `@mitomein/base64url` だけである。Broker（`apps/broker`）が、[ID トークンの検証](../../apps/broker/src/http/oidc-rp.ts)、[GitHub App の認証](../../apps/broker/src/github/app-auth.ts)、DA 経路の[委譲証明](../../apps/broker/src/domain/da-assertion.ts)に利用する。ID トークンのクレームの検証は Broker の部品が担い、その検査は [Broker の OIDC RP 部品](../../docs/verification/testing/local-checks.html#oidc-rp-component)が定める。

`package.json` の `mitomein.kind` は `standard` である。標準パッケージは、ほかの標準パッケージと Web 標準 API にだけ依存する。この方針は[標準規格の実装を共有する範囲](../../docs/architecture/platform/index.html#shared-standard-packages)が定める。[依存境界検査](../../scripts/check-boundaries.mjs)は、実行時依存が workspace 内の標準パッケージに限られることと、`src` が宣言した依存の外やテストコードを import しないことを確認する。`src` の型検査は ES2024 と WebWorker の型定義だけを読み込む。

## 検証

- [test/jws.test.ts](test/jws.test.ts) は、[RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html) Appendix A.4 の Ed25519 署名と RFC 7515 Appendix A.2 の RS256 署名を再現する。`signJwt` の署名は、独立した実装である `node:crypto` でも検証する。許可していない方式、方式と鍵の不一致、未登録の `kid`、`typ` の不一致、余分なヘッダーメンバー、改変した payload、同じ `kid` の別の鍵、不正な形式、不正な UTF-8 と BOM、上限を超える長さの拒否を確認する。
- [test/ml-dsa.test.ts](test/ml-dsa.test.ts) は、ML-DSA-65 の署名が空の context で 3309 バイトになること、受信したバイト列に対して検証すること、明示的な許可と一致する公開鍵を要求することを確認する。未対応、未知、または曖昧な保護ヘッダー、重複した JSON メンバー、非正規の符号化、切り詰め、署名の改変の拒否も確認する。鍵は実行時に生成する。

これらは部品の検証であり、本人確認やセッション確立の完了条件を満たした根拠にはならない。

リポジトリのルートで `pnpm exec vitest run packages/jws/test` と `pnpm --filter @mitomein/jws run typecheck` を実行する。準備と共通検査は[開発手順](../../CONTRIBUTING.md)に従う。標準パッケージを横断する検査の範囲は[標準パッケージの検査](../../docs/verification/testing/local-checks.html#standard-packages)が定める。

## 来歴

[OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages/jws)から、実装、RFC 7515 と RFC 8037 の署名ベクター、独立した実装による検証テストを取り込んだ。`package.json` の名前空間、分類用メタデータ、ライセンス表記と、共通設定を継承する `tsconfig.json` を変更した。

Mitomein で次を追加した。

- 余分な保護ヘッダーメンバー、非正規の署名、長さの異なる署名、不正な UTF-8 の拒否テスト
- RFC 9964 の ML-DSA-65 による署名と検証、そのテスト
- 重複した JSON メンバーの拒否
- `MAX_TOKEN_LENGTH` の export
