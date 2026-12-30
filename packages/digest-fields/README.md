# @mitomein/digest-fields

HTTP メッセージの内容のダイジェスト（[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html)）を SHA-256 で計算し、受信した値と照合する標準パッケージ。

## 提供する範囲

公開 API は [src/index.ts](src/index.ts) が export し、[src/digest-fields.ts](src/digest-fields.ts) が定義する。

- `isDigestAlgorithm` は、`Content-Digest` のメンバーキーがこのパッケージで計算できる方式かを完全一致で判定する。対応する方式は `sha-256` だけである。
- `computeDigest` は、渡されたバイト列のダイジェストを Web Crypto で計算する。
- `verifyDigest` は、受信したダイジェストを内容から計算した値と照合する。比較では、一致した先頭バイト数が処理時間に表れない方法を使う。長さが異なるダイジェストは例外にせず `false` を返す。

## 保証しない範囲

`Content-Digest` フィールドの解析と直列化は行わない。フィールドは RFC 9651 の Dictionary であり、呼び出し側が解析して得たキーとバイト列を渡す。内容には、解析する前の送受信バイト列をそのまま渡す。

`sha-256` 以外の方式は計算しない。どの方式を必須とするか、ダイジェストを署名で保護するかは呼び出し側が決める。

## 依存と利用元

実行時の依存はなく、Web Crypto だけを使う。Broker（`apps/broker`）が利用する。Broker の[要求署名の検証](../../apps/broker/src/http/signature.ts)は、`verifyDigest` で本文を `Content-Digest` と照合する。

`package.json` の `mitomein.kind` は `standard` である。標準パッケージは、ほかの標準パッケージと Web 標準 API にだけ依存する。この方針は[標準規格の実装を共有する範囲](../../docs/architecture/platform/index.html#shared-standard-packages)が定める。[依存境界検査](../../scripts/check-boundaries.mjs)は、実行時依存が workspace 内の標準パッケージに限られることと、`src` が宣言した依存の外やテストコードを import しないことを確認する。`src` の型検査は ES2024 と WebWorker の型定義だけを読み込む。

## 検証

[test/digest-fields.test.ts](test/digest-fields.test.ts) は RFC 9530 Appendix B の `Content-Digest` 値 3 件（B.1 の全内容、B.2 の空の内容、B.3 の範囲応答）で計算と照合を確認する。別の内容のダイジェストと長さが異なるダイジェストの拒否、`sha-256` 以外のキー（`sha-512`、`md5`、大文字の `SHA-256`）の否定も確認する。比較時間の一定性はテストしていない。

リポジトリのルートで `pnpm exec vitest run packages/digest-fields/test` と `pnpm --filter @mitomein/digest-fields run typecheck` を実行する。準備と共通検査は[開発手順](../../CONTRIBUTING.md)に従う。標準パッケージを横断する検査の範囲は[標準パッケージの検査](../../docs/verification/testing/local-checks.html#standard-packages)が定める。

## 来歴

[OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages/digest-fields)から、RFC 9530 の実装と既存テストを変更せずに取り込んだ。変更したのは `package.json` の名前空間、分類用メタデータ、ライセンス表記と、共通設定を継承する `tsconfig.json` だけである。
