# @mitomein/base64url

パディングなしの base64url（[RFC 4648](https://www.rfc-editor.org/rfc/rfc4648.html) §5、[RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html) §2）を符号化し、正規形だけを復号する標準パッケージ。

## 提供する範囲

公開 API は [src/index.ts](src/index.ts) が export し、[src/base64url.ts](src/base64url.ts) が定義する。

- `base64urlEncode` はバイト列をパディングなしの base64url にする。空の入力は空文字列になる。
- `base64urlDecode` は正規形だけを復号し、それ以外を `InvalidBase64urlError` で拒否する。拒否するのは、パディング、URL 安全なアルファベット以外の文字（`+`、`/`、空白を含む）、4 で割って 1 余る長さ、ゼロでない末尾ビットである。

一つのバイト列に対して受理する表記は一つに限る。復号した値を比較する検査を、別の表記で回避させないためである。

## 保証しない範囲

パディング付きの base64 と標準アルファベット（RFC 4648 §4）は扱わない。復号した値の長さと意味は呼び出し側が検査する。

## 依存と利用元

実行時の依存はない。`@mitomein/jwk-thumbprint`、`@mitomein/jws`、`@mitomein/pkce` と Broker（`apps/broker`）が利用する。

`package.json` の `mitomein.kind` は `standard` である。標準パッケージは、ほかの標準パッケージと Web 標準 API にだけ依存する。この方針は[標準規格の実装を共有する範囲](../../docs/architecture/platform/index.html#shared-standard-packages)が定める。[依存境界検査](../../scripts/check-boundaries.mjs)は、実行時依存が workspace 内の標準パッケージに限られることと、`src` が宣言した依存の外やテストコードを import しないことを確認する。`src` の型検査は ES2024 と WebWorker の型定義だけを読み込む。

## 検証

[test/base64url.test.ts](test/base64url.test.ts) は RFC 4648 §10 の 7 ベクターで、パディングを除いた符号化と復号の一致、パディング付き表記の拒否を確認する。アルファベット外の文字、長さ、末尾ビットの拒否を直接検査するテストはこのパッケージにない。標準アルファベットの文字とゼロでない末尾ビットの拒否は、`@mitomein/pkce` のテストが `isS256CodeChallenge` を通して確認する。

リポジトリのルートで `pnpm exec vitest run packages/base64url/test` と `pnpm --filter @mitomein/base64url run typecheck` を実行する。準備と共通検査は[開発手順](../../CONTRIBUTING.md)に従う。標準パッケージを横断する検査の範囲は[標準パッケージの検査](../../docs/verification/testing/local-checks.html#standard-packages)が定める。

## 来歴

[OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages/base64url)から、実装と公開テストベクターを含むテストを変更せずに取り込んだ。変更したのは `package.json` の名前空間、分類用メタデータ、ライセンス表記と、共通設定を継承する `tsconfig.json` だけである。
