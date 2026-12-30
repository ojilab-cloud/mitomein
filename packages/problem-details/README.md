# @mitomein/problem-details

HTTP API のエラーを表す Problem Details（[RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html)）の型とメディアタイプを定義する標準パッケージ。

## 提供する範囲

公開 API は [src/index.ts](src/index.ts) が export し、[src/problem-details.ts](src/problem-details.ts) が定義する。

- `PROBLEM_JSON_MEDIA_TYPE` は、JSON で直列化した Problem Details のメディアタイプである（RFC 9457 §3）。
- `ProblemDetails` は、標準メンバー `type`、`status`、`title`、`detail`、`instance` をすべて任意とする読み取り専用の型である（§3.1）。API が定義する拡張メンバー（§3.2）は型引数で加える。

## 保証しない範囲

実行時の処理を持たない。応答の生成、受信した JSON の検証、問題種別を表す URI の定義、`status` と実際の状態コードの一致は呼び出し側が担う。

## 依存と利用元

実行時の依存はない。Broker の[エラー応答](../../apps/broker/src/http/problem.ts)が利用する。

`package.json` の `mitomein.kind` は `standard` である。標準パッケージは、ほかの標準パッケージと Web 標準 API にだけ依存する。この方針は[標準規格の実装を共有する範囲](../../docs/architecture/platform/index.html#shared-standard-packages)が定める。[依存境界検査](../../scripts/check-boundaries.mjs)は、実行時依存が workspace 内の標準パッケージに限られることと、`src` が宣言した依存の外やテストコードを import しないことを確認する。`src` の型検査は ES2024 と WebWorker の型定義だけを読み込む。

## 検証

このパッケージにテストはない。型は `pnpm --filter @mitomein/problem-details run typecheck` で検査する。エラー応答の内容は Broker のテストが確認する。準備と共通検査は[開発手順](../../CONTRIBUTING.md)に従う。標準パッケージを横断する検査の範囲は[標準パッケージの検査](../../docs/verification/testing/local-checks.html#standard-packages)が定める。

## 来歴

[OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages/problem-details)から、型とメディアタイプを変更せずに取り込んだ。変更したのは `package.json` の名前空間、分類用メタデータ、ライセンス表記と、共通設定を継承する `tsconfig.json` だけである。
