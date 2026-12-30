# @mitomein/pkce

Proof Key for Code Exchange（[RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html)）の S256 方式について、code verifier の形式判定、code challenge の導出、code challenge の形式判定を提供する標準パッケージ。

## 提供する範囲

公開 API は [src/index.ts](src/index.ts) が export し、[src/pkce.ts](src/pkce.ts) が定義する。

- `isCodeVerifier` は、値が code verifier の形式かを判定する。形式は、非予約文字 `A-Z`、`a-z`、`0-9`、`-`、`.`、`_`、`~` の 43 文字以上 128 文字以下である（RFC 7636 §4.1）。
- `s256CodeChallenge` は、verifier の SHA-256 をパディングなしの base64url にした 43 文字の challenge を返す（§4.2）。
- `isS256CodeChallenge` は、値が S256 の challenge の形式かを判定する。形式は、32 バイトを表す 43 文字の正規のパディングなし base64url である。

## 保証しない範囲

`s256CodeChallenge` は、形式を検証済みの verifier を前提とし、入力を検査しない。呼び出し側は `isCodeVerifier` で先に確認する。

verifier に使う乱数の生成、verifier の保存、認可応答との対応付けは呼び出し側が行う。受け付ける方式を決めるのは認可サーバーの方針であり、このパッケージは S256 だけを扱う。`plain` 方式は扱わない。

## 依存と利用元

実行時の依存は `@mitomein/base64url` だけである。Broker（`apps/broker`）が、[Console ログイン](../../apps/broker/src/http/console-login.ts)と [GitHub の本人連携](../../apps/broker/src/github/user-oauth.ts)で challenge の導出に利用する。

`package.json` の `mitomein.kind` は `standard` である。標準パッケージは、ほかの標準パッケージと Web 標準 API にだけ依存する。この方針は[標準規格の実装を共有する範囲](../../docs/architecture/platform/index.html#shared-standard-packages)が定める。[依存境界検査](../../scripts/check-boundaries.mjs)は、実行時依存が workspace 内の標準パッケージに限られることと、`src` が宣言した依存の外やテストコードを import しないことを確認する。`src` の型検査は ES2024 と WebWorker の型定義だけを読み込む。

## 検証

[test/pkce.test.ts](test/pkce.test.ts) は、RFC 7636 Appendix B の verifier から challenge を導出し、両者の形式を受理することを確認する。verifier の長さの境界（42、43、128、129 文字）と非予約文字以外の拒否、challenge のパディング、長さ、標準 base64 のアルファベット、ゼロでない末尾ビットの拒否も確認する。

リポジトリのルートで `pnpm exec vitest run packages/pkce/test` と `pnpm --filter @mitomein/pkce run typecheck` を実行する。準備と共通検査は[開発手順](../../CONTRIBUTING.md)に従う。標準パッケージを横断する検査の範囲は[標準パッケージの検査](../../docs/verification/testing/local-checks.html#standard-packages)が定める。

## 来歴

[OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages/pkce)から、S256 の実装と RFC 7636 Appendix B を含むテストを取り込んだ。実装の変更は import の名前空間だけで、テストは変更していない。`package.json` の名前空間、分類用メタデータ、ライセンス表記と、共通設定を継承する `tsconfig.json` も変更した。
