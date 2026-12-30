# @mitomein/jwk-thumbprint

JWK Thumbprint（[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html)）を SHA-256 で計算する標準パッケージ。Ed25519、RSA、ML-DSA-65 の鍵だけを受理し、それ以外はハッシュせずに拒否する。

## 提供する範囲

公開 API は [src/index.ts](src/index.ts) が export する。

[src/jwk-thumbprint.ts](src/jwk-thumbprint.ts) の `jwkThumbprint` は、解析済みで未信頼の JWK から Thumbprint を計算し、43 文字のパディングなし base64url で返す。ハッシュの入力は、必須メンバーだけを辞書順に並べた空白のない JSON である（RFC 7638 §3.2、§3.3）。

| 鍵 | ハッシュするメンバー | 追加の条件 |
| --- | --- | --- |
| Ed25519（[RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html) §2） | `crv`、`kty`、`x` | `x` は 32 バイト |
| RSA（[RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html) §6.3） | `e`、`kty`、`n` | なし |
| ML-DSA-65 の AKP（[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)） | `alg`、`kty`、`pub` | `pub` は 1952 バイト |

`use`、`kid`、秘密の `d` と `priv` など、上表にないメンバーはハッシュに含めない。このため秘密鍵の JWK と公開鍵の JWK は同じ Thumbprint になる。

次の入力は `InvalidJwkError` で拒否する。

- オブジェクトでない値
- `kty` が `OKP`、`RSA`、`AKP` 以外の鍵
- `crv` が `Ed25519` 以外の OKP 鍵
- `alg` が `ML-DSA-65` 以外の AKP 鍵
- 必須メンバーが欠けている、文字列でない、または正規の base64url でない鍵
- 上表の長さに合わない鍵
- `alg` が廃止された `EdDSA` の鍵（`kty` を問わない）

[src/sha256.ts](src/sha256.ts) の `sha256Base64url` は、バイト列または文字列の SHA-256 をパディングなしの base64url で返す。文字列は UTF-8 でハッシュする。

## 保証しない範囲

Thumbprint の一致は鍵を識別するだけで、鍵を信頼する根拠にはならない。どの鍵を信頼するかは呼び出し側が別に定める。

メンバーの値が暗号上有効な鍵であることは確認しない。RSA の鍵長と指数も検査しない。SHA-256 以外のハッシュは扱わない。

## 依存と利用元

実行時の依存は `@mitomein/base64url` だけである。Broker（`apps/broker`）が利用する。Broker の[要求署名の検証](../../apps/broker/src/http/signature.ts)は、検証に使う公開鍵の Thumbprint を署名の `keyid` と照合する。

`package.json` の `mitomein.kind` は `standard` である。標準パッケージは、ほかの標準パッケージと Web 標準 API にだけ依存する。この方針は[標準規格の実装を共有する範囲](../../docs/architecture/platform/index.html#shared-standard-packages)が定める。[依存境界検査](../../scripts/check-boundaries.mjs)は、実行時依存が workspace 内の標準パッケージに限られることと、`src` が宣言した依存の外やテストコードを import しないことを確認する。`src` の型検査は ES2024 と WebWorker の型定義だけを読み込む。

## 検証

- [test/jwk-thumbprint.test.ts](test/jwk-thumbprint.test.ts) は、RFC 7638 §3.1 の RSA 鍵と RFC 8037 Appendix A.3 の Ed25519 鍵の Thumbprint を再現し、オブジェクトでない値の拒否を確認する。
- [test/akp.test.ts](test/akp.test.ts) は、AKP で `alg`、`kty`、`pub` だけをハッシュすることを確認する。期待値は Python の hashlib で独立に計算した値である。不正な AKP と未対応の AKP の拒否、実行時に生成してエクスポートした ML-DSA-65 公開鍵の受理も確認する。
- Rust の `mitomein-httpsig` が計算した `keyid` との一致は、[共有フィクスチャ](../../fixtures/httpsig/README.md)の相互運用検査が確認する。

リポジトリのルートで `pnpm exec vitest run packages/jwk-thumbprint/test` と `pnpm --filter @mitomein/jwk-thumbprint run typecheck` を実行する。準備と共通検査は[開発手順](../../CONTRIBUTING.md)に従う。標準パッケージを横断する検査の範囲は[標準パッケージの検査](../../docs/verification/testing/local-checks.html#standard-packages)が定める。

## 来歴

[OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages/jwk-thumbprint)から、RFC 7638 の実装と既存テストを取り込んだ。Mitomein で RFC 9964 の ML-DSA-65 AKP とそのテストを追加した。取り込んだ実装のほかの変更は import の名前空間だけで、既存テストは変更していない。`package.json` の名前空間、分類用メタデータ、ライセンス表記と、共通設定を継承する `tsconfig.json` も変更した。
