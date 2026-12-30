# @mitomein/oidc-discovery

[OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) の OpenID Provider Metadata の型、Discovery URL の構築、受信したメタデータの検証を提供する標準パッケージ。

## 提供する範囲

公開 API は [src/index.ts](src/index.ts) が export する。

[src/oidc-discovery.ts](src/oidc-discovery.ts) は次を定義する。

- `ProviderMetadata` は、Discovery 1.0 §3 のメンバーを同じ必須・任意の区別で表す型である。RP-Initiated Logout 1.0 のログアウトエンドポイント、PKCE の方式（[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html) §2）、`iss` 応答パラメーター（[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html) §3）の対応状況も含む。
- `openIdConfigurationUrl` は、issuer の末尾の `/` を除き、`OPENID_CONFIGURATION_PATH` を付けた URL を返す（§4.1）。issuer が後述の条件を満たさない場合は拒否する。

[src/validation.ts](src/validation.ts) の `parseProviderMetadata` は、解析済みの Discovery 文書を検証して `ProviderMetadata` として返す。確認する内容は次のとおりである。満たさない文書は `InvalidProviderMetadataError` で拒否する。

- 文書が JSON オブジェクトである。
- 必須メンバーがあり、既知の任意メンバーが型に合う。
- `issuer`、`authorization_endpoint`、`jwks_uri` と、エンドポイントを表す任意メンバーが HTTPS URL である。資格情報とフラグメントを含む URL、前後に空白がある値は拒否する。
- `issuer` が、呼び出し側の期待する issuer と文字列として完全に一致する（§4.3）。URL として正規化した比較はしない。

未知の拡張メンバーは検証せずに保持する。

期待する issuer と Discovery URL の構築に使う issuer は、HTTPS URL であり、クエリー、フラグメント、資格情報を含まないことを確認する。

## 保証しない範囲

検証は受信した値の形式と issuer の照合に限る。次は呼び出し側の責務である。

- Discovery 文書の取得、接続先の制限、キャッシュ
- 取得先とエンドポイントを信頼する設定
- 認可コードフローで `token_endpoint` が存在することの確認
- ID トークンのクレームの検証

`service_documentation`、`op_policy_uri`、`op_tos_uri` は文字列であることだけを確認し、URL としては検証しない。ログインと秘密情報の処理は含まない。

## 依存と利用元

実行時の依存はない。Broker の [OIDC クライアント](../../apps/broker/src/oidc/client.ts)が利用する。

`package.json` の `mitomein.kind` は `standard` である。標準パッケージは、ほかの標準パッケージと Web 標準 API にだけ依存する。この方針は[標準規格の実装を共有する範囲](../../docs/architecture/platform/index.html#shared-standard-packages)が定める。[依存境界検査](../../scripts/check-boundaries.mjs)は、実行時依存が workspace 内の標準パッケージに限られることと、`src` が宣言した依存の外やテストコードを import しないことを確認する。`src` の型検査は ES2024 と WebWorker の型定義だけを読み込む。

## 検証

- [test/oidc-discovery.test.ts](test/oidc-discovery.test.ts) は、Discovery 1.0 §4.1 の例と、末尾の `/` を除く場合の URL を確認する。
- [test/validation.test.ts](test/validation.test.ts) は、必須メンバー、任意メンバー、未知の拡張を持つ文書の受理と、`token_endpoint` のない文書の受理を確認する。型の不一致、HTTPS でない URL、資格情報やフラグメントを含む URL、issuer の不一致、不正な期待 issuer の拒否も確認する。issuer の比較では、末尾の `/`、ホスト名の大文字、既定ポートの明示だけが異なる値も不一致として扱う。

実際の OP から取得した文書は使っていない。

リポジトリのルートで `pnpm exec vitest run packages/oidc-discovery/test` と `pnpm --filter @mitomein/oidc-discovery run typecheck` を実行する。準備と共通検査は[開発手順](../../CONTRIBUTING.md)に従う。標準パッケージを横断する検査の範囲は[標準パッケージの検査](../../docs/verification/testing/local-checks.html#standard-packages)が定める。

## 来歴

[OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages/oidc-discovery)から、メタデータ型、Discovery URL の構築とそのテストを取り込んだ。`package.json` の名前空間、分類用メタデータ、ライセンス表記と、共通設定を継承する `tsconfig.json` を変更した。

Mitomein で、受信したメタデータの検証（`src/validation.ts`）と拒否テストを追加した。Discovery URL の構築時に issuer を検証する処理も追加した。どちらも移植元にはない検証である。
