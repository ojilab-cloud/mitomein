# 開発環境と検証

[プロジェクト概要](../../README.md) · [MVP](README.md) · [技術選定](../design/platform.md) · [完了条件](acceptance.md)

## 委譲モデル改訂と検証証拠

現在の委譲契約は、[不変の Permission Set](permission-sets.md) と、一つの Condition × 一つの集合 × 一つの Rule からなる[版を持たない Policy](../design/delegation-policy.md)です。CLI は提案だけを作成し、Console の直接作成または提案受理を本人の最終承認とします。独立した Policy Approval オブジェクトや旧設定の自動承認はありません。

この文書のコミット・日付を伴う検証記録は、その時点の実装に対する履歴です。旧モデルの成功結果を新しい委譲モデルの証拠に流用しません。改訂後は[完了条件](acceptance.md)の加算的評価、条件の ID 束縛、提案の再検証・単回受理、不変性、取り消し後の発行停止を改めて検証します。実環境の確認はローカル検査と区別します。

## 現在動く範囲

| 場所 | 確認できる動作 |
| --- | --- |
| [Broker](../../apps/broker/) | GET /healthz、CLI ペアリング（開始・セッション確立・Console 詳細と判断）、署名付きセッション照会・CLI ログアウト・申請作成・取得・取り消し、Grant 照会・Credential 取得・失効報告、Console のログイン・callback・セッション照会・ログアウトを提供する。設定・保存層がない経路は 503。未定義のパスは 404、メソッド違いは 405 を認証前に返す |
| [Console](../../apps/console/README.md) | 折りたたみ式サイドバーから、本人の申請一覧・詳細・承認・拒否・判断履歴と外部連携を選ぶ。SolidJS と標準 Web API で同じオリジンの Broker に接続し、通信失敗後に再試行できる。ローカルのブラウザ検査手順はリンク先に記載する |
| [CLI](cli.md) | 公開コマンドはヘルプ・バージョン、1 起動 1 セッションの `mitomein run`、名前付きセッションの [`mitomein login`・`run --session`・`logout`](cli-session.md)（明示的トラストアンカーの HTTPS Transport 使用）を提供する。実バイナリのローカル HTTPS E2E（`test:cli:https`・`test:cli:session`）は合成サービスで確認済み。本番入口への接続と期間選択は実装済み。配備先の有効化・実サービスの検証と、同一 UID 共有・運用上限の Human 判断は別途確認する |

Broker の[保存層](../design/storage.md)には D1 用マイグレーションと原子操作があります。`pnpm exec vitest run apps/broker/test/store.test.ts` で、同じ SQL を node:sqlite 上で検査できます。本番入口は `DB` バインディングから保存層と認証・発行経路を構成します。配布設定とマイグレーション適用手順は [本番設定](deploy.md)に従い、配備先の適用状況は実環境の記録で確認します。Console の本人確認は [#25](https://github.com/ojilab-cloud/mitomein/issues/25) に実環境の確認済み項目として記録されていますが、それだけで CLI の発行経路の検証完了とは扱いません。

実際の認証情報や申請を扱う前に、対象環境の設定と D1 の準備を確認します。`mitomein run` および名前付きセッションを含むローカル HTTPS E2E（`test:cli:https`・`test:cli:session`）は合成サービスと試験専用 TLS によるオフライン検査であり、認証・承認・発行・GitHub での操作に対する実環境での検証は[完了条件](acceptance.md)に沿って進めます。

[CLI の委譲管理](cli-presets.md)は権限・集合・Policy の照会と変更提案を扱い、Console 受理なしに権限を変更しません。CLI の実行コマンド契約、HTTPS Transport と依存審査、ローカル実行 API、Broker プロトコル、再試行と検査の範囲は [CLI の内部 API](cli.md) にまとめています。`cargo test --locked -p mitomein` は合成トークン・合成 TLS フィクスチャ・偽 Transport で実行でき、本番の通信や資格情報は不要です。

## Broker の本番設定

設定の一覧、Human が決める事項、D1 の作成とマイグレーション、Secrets、公開経路、cron、反映と復旧時の注意は [Broker の本番設定とデプロイ手順](deploy.md)にまとめています。設定欠落は対応経路で 503、GitHub App 設定または D1 の未解除の組織連携が利用不可の場合、対象解決による評価は Decision failed となり、Grant を作りません。

## Credential 経路のオフライン検査

`GET /v1/grants/:id`、`POST /v1/grants/:id/credentials`、`POST /v1/issuances/:id/revocation` は申請元の署名付きセッションに限定します。取得には acquisitionId を指定し、同じ ID の再送にはトークンを返しません。GitHub 設定と信頼できる時刻の欠落は claim 前に 503、実効権限の再確認失敗は 409 です。本番の解決器は有効な App 設定と D1 の明示的な組織連携で接続されます。申請時・発行時の Installation への JWT GET と発行応答のリポジトリ ID 集合・全所有者 ID の照合はオフライン検査の対象であり、実 GitHub との互換性は別途確認します。

`pnpm exec vitest run apps/broker/test/credentials.test.ts apps/broker/test/app.test.ts` は、生成した RSA 鍵で JWT を検証する偽 GitHub と node:sqlite を使います。同じ acquisitionId の並行 8 件で発行が一回となること、個別承認の二回目拒否、結果不明からの再発行拒否、範囲・期限の不一致と根拠取り消し時の保留・失効、受領者の報告と Broker 確認の区別を検査します。トークンを返すのは引き渡しを確定した 201 本文だけです。

受領者の失効報告は自己申告として記録します。CLI は `providerRevocation: "recipient"` のときにトークン自身で GitHub へ一回だけ失効を要求し、その結果を報告します（[CLI の失効仕様](cli.md#cli-による-github-トークンの失効)）。偽 Transport とローカル TLS で宛先・転送禁止・分類・処理順序・秘密非出力を検査し、実 GitHub の失効と失効後の拒否は別途実測します。metadata を含む付随権限、実 GitHub の応答・期限・JWT 互換性はこの検査では未確認です。このオフライン検査では実 GitHub、実 D1、リモート Workers、CLI の通信を検証せず、実発行も有効にしません。

`test/app.test.ts` は認証方式ごとの合成、設定欠落・不正、404・405 の先行、Cookie と Origin の拒否を検査します。依存境界検査は `src/` から `test/` への import を拒否します。試験用の OP と署名 Worker は本番入口に含めません。

2026-12-13 に、基点 `3a46ff8caaf920d1995e0171cee7f337bc2162b3267ad73eeb0d558df6e10ad9` へ追加した合成を Linux x64、Node.js 26.12.1、pnpm 11.25.0 で検査し、`pnpm run check` が成功しました。cf build の出力に `op.test` と `signature-worker` がないこと、出力設定に互換性フラグがあること、prebuilt dry run の成功を確認しました。指定版 Node.js 24.24.0、実 OP、実 D1、リモート Workers では未検証です。

## ローカルでの確認

1. [Node.js の指定版](../../.node-version)と rustup を用意します。[package.json](../../package.json) に指定した pnpm を Corepack で有効にし、Rust は [rust-toolchain.toml](../../rust-toolchain.toml) の指定に従います。
2. リポジトリのルートで `pnpm install --frozen-lockfile --ignore-scripts` を実行します。Cargo は [Cargo.lock](../../Cargo.lock) を使います。
3. `pnpm run check` で下表の検査をまとめて実行します。Google Workspace、GitHub App、Cloudflare の秘密情報は不要です。Linux の通常 Git/gh adapter 検査には Docker と非 root のホスト利用者が必要です。固定イメージを `--network none`、ホストと同じ UID/GID、全 capability の削除で起動し、ループバック以外の不在を内部でも確認します。Docker が利用できない場合はスキップせず失敗にします。
4. `pnpm run dev` で Console をビルドし、cf CLI が表示するローカル URL を開きます。Console の変更後は再起動して静的ファイルを更新します。
5. `cargo run --locked -- --help` で CLI を確認します。

### Console の配信ヘッダーの検査

2026-12-13 に、基点 `35dae1d6bd84f673f10d8f028f98a63e225a2bb9f79aa7325470a35e9af87d17` へ追加した配信設定を Linux x64、Node.js 26.12.1、pnpm 11.25.0、cf CLI 1.0.0-beta.21、Vite 8.3.5 で検査しました。`pnpm run build` は Console の `_headers` を cf build の静的アセット成果物に含め、prebuilt dry run も成功しました。Console のテストは成果物の CSP の各指令と残り三つのヘッダーを解析し、ビルド済み HTML にインラインの script・style・イベント属性がないことを確認します。HSTS はドメイン全体の判断が未決のため設定していません。

`pnpm run dev` を起動し、`curl` で `http://127.0.0.1:5173/` と `/manifest.webmanifest` を取得すると、両方とも 200 でしたが、CSP、X-Content-Type-Options、Referrer-Policy、X-Frame-Options は付いていませんでした。この開発サーバーで `_headers` の適用は確認できず、成果物への同梱とは区別します。Worker を静的ファイルの前に追加する構成変更は行っていません。実 Workers 上のヘッダー適用、ブラウザによる CSP・埋め込み拒否、スマートフォン実機、指定版 Node.js 24.24.0 は未確認です。

同日に、基点 `8eec6954a9f6f81004ed390a4fcab73ca1adf8e481f11c51113d6b40fe2fd8c4` へ追加したローカルプレビュー検査を、上記環境と Miniflare 5.20261019.2-beta、workerd 1.20261019.1 で実行しました。ビルド済み Broker と静的アセットを読み込み、ヘッダーの手動注入なしで `/` と `/manifest.webmanifest` の応答が 200、本文が成果物と同一、指定の CSP と残り三つのヘッダーが付くことを確認しました。HSTS は付きません。外向き通信を拒否した検査で Console の全 92 テストが成功しました。これは開発サーバーとは別のローカルアセット配信の確認であり、本番へのデプロイや実ブラウザの検証ではありません。

## テストで得る保証と復旧時間

小さな変更をデプロイして実環境で確かめる開発では、修正版を届けるまでに何度も CI を通すことがあります。必須の検査で待ち時間が延びると、そのたびに復旧が遅れ、平均復旧時間（MTTR）も延びます。一方、修正の誤りを CI で発見できれば、再度のデプロイや障害を防げます。実装を担当する人や AI エージェントは、テストを追加・維持するたびに、どの障害を新たに検出できるかと、以後の変更や復旧にかかる時間を比較します。

まず型と処理の流れを設計し、不正な状態を作れないようにします。テストは、実行しなければ確かめられない不変条件を検証する最後の手段です。既存の検証で見逃す不具合を具体的に示せる場合に限り、利用経路を通す E2E、入力を変えても成り立つ性質を調べるプロパティベーステスト（PBT）、または実行時にしか観測できないロジックの検査を必要最小限だけ残します。

たとえば、同じ委譲の同時交換で発行が一度に限られるかは、実際のデータベースで競合させて確かめます。ログの文言や定数を期待値に転記しても、発行が一度に限られる根拠にはなりません。こうした多重定義は削除します。検証用スクリプトにも同じ基準を適用し、内部手順を模擬する代わりに、実際の成果物や外部への副作用を直接確かめます。

CI の改善では、テスト件数だけで判断せず、必須の検査がすべて終わるまでの実測時間から、どの処理で待たされるかを調べます。独立した検査の並列実行や、固定時間の待機を完了の検知に置き換える方法を検討します。PR の差分に応じて検査を絞るときは間接依存も含め、影響範囲を特定できなければ広く検査します。キャッシュは結果に影響する入力が変われば無効になる範囲で使います。

## CI で確かめること

[GitHub Actions](../../.github/workflows/ci.yml) は読み取り権限で検査を実行します。

| 検査 | 保証する範囲 |
| --- | --- |
| 依存境界 | 直接依存のバージョン固定、実行時の外部パッケージ依存、標準パッケージの依存方向、ソースディレクトリをまたぐ相対 import、CLI への暗黙 TLS ルート証明書クレート非混入を確認する |
| 型と振る舞い | Worker とブラウザの型環境を分けて検査し、標準パッケージとアプリのテストを実行する |
| Rust | CLI、署名 crate、`tools/github-app` のフォーマット、Clippy、テスト、ビルドを確認する |
| CLI と workerd | `test:cli:workerd`、`test:cli:https`、`test:cli:session` で Rust のフロー・実バイナリと本物の Broker・ローカル D1 を接続し、ペアリング・名前付きセッションの再利用と掃除・取得・実行・失効報告・ログアウトと拒否・不信を合成データで確認する。`test:cli:git` は[通常 adapter の非対話利用と helper](cli-github.md#ローカルの回帰検査)も検査する |
| GitHub App 開発ツール | `test:github-app-tool` で独立した Rust バイナリの作成・インストール URL・接続確認と、秘密の非保存・端末入出力の拒否を合成 GitHub で確認する |
| 配布物 | 生成処理が[配布 tar](release-bundle.md)の形式・収録対象・上限と危険な入力の拒否を強制する。`test:release` は実際の tar の環境値・チェックアウトパスの非混入、二回の build の再現性、展開後のオフライン prebuilt dry run を確認し、`check:deploy` はその build 出力を再利用する |

本番への反映は別の権限で行います。[Broker 自身と配布経路の保護](../design/platform.md#ビルドとデプロイ)は、実際に付与した権限とリポジトリの保護設定を含めて検証します。ローカルでの成功だけで実環境の検証を完了としません。

## 標準パッケージの来歴

[OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages)から、次のパッケージを取り込みました。パッケージの名前空間と分類用のメタデータを Mitomein に合わせ、TypeScript の共通設定を継承しています。

| パッケージ | 取り込み範囲 |
| --- | --- |
| [base64url](../../packages/base64url/) | 実装と公開テストベクターを含むテストを変更せず取り込み |
| [problem-details](../../packages/problem-details/) | 型とメディアタイプを変更せず取り込み。エラー応答は Broker のテストで確認 |
| [structured-fields](../../packages/structured-fields/) | RFC 9651 の実装、HTTPWG のベクターとライセンス、既存テストを取り込み |
| [digest-fields](../../packages/digest-fields/) | RFC 9530 の実装と既存テストを取り込み |
| [http-message-signatures](../../packages/http-message-signatures/) | RFC 9421 の実装と既存テストを取り込み。ML-DSA-65 の検証部品を追加 |
| [jwk-thumbprint](../../packages/jwk-thumbprint/) | RFC 7638 の実装と既存テストを取り込み。RFC 9964 の ML-DSA-65 AKP を追加 |
| [jws](../../packages/jws/) | 実装と RFC 7515・8037 の署名ベクター、独立実装との検証テストを取り込み。不正なヘッダー、署名、UTF-8 の拒否テストを追加 |
| [pkce](../../packages/pkce/) | S256 の実装と RFC 7636 Appendix B を含むテストを変更せず取り込み |
| [oidc-discovery](../../packages/oidc-discovery/) | メタデータ型、Discovery URL の構築とテストを取り込み。受信したメタデータの検証と拒否テストを追加 |

### HTTP 署名用パッケージの変更点と検証範囲

追加した四パッケージの既存テストは import の名前空間だけを変更しています。ML-DSA-65 は Web Crypto API を使い、[固定した NIST ACVP の sigVer ベクター](../../packages/http-message-signatures/test/acvp/README.md)と改変拒否のテストで検証します。AKP は必須メンバーの `alg`、`kty`、`pub` だけをハッシュし、ML-DSA-65 以外と不正な鍵長を拒否します。

HTTP 要求用の新しい検証関数は `alg="ml-dsa-65"` と空の context に固定し、他方式の鍵を拒否します。移植元の ECDSA 専用関数は既存テストの互換性のため残っていますが、新しい検証関数からは呼びません。Broker の署名経路は ML-DSA-65 専用関数だけを使います。信頼する鍵、必須の署名対象、本文、時刻、nonce の確認は呼び出し側に残り、これらの関数だけでは要求を認証できません。

### 認証用パッケージの変更点と検証範囲

JWS の保護ヘッダーは alg、kid、typ の三つに限り、検証側の明示的な許可方式と鍵に一致する必要があります。共有部品は Ed25519、RS256 と RFC 9964 の ML-DSA-65 を扱いますが、OIDC は Ed25519・RS256、GitHub App は RS256 の制限を維持します。ML-DSA-65 は [DA の内部 compact 候補](../extensions/da-issuance-prototype.md#合成の署名と内部モジュールによる非接続検証)だけで許可し、製品の認証方式を拡張しません。署名検証に成功しても、issuer、audience、有効期限などのクレームは未検証です。Google OP や GitHub との実環境での互換性は未確認であり、このプロファイルをそのままログインに接続していません。

PKCE の導出関数は、形式を検証済みの verifier を前提とする移植元の契約を維持します。呼び出し側は isCodeVerifier で確認し、乱数の生成、保存、認可応答との対応付けを別途行います。

Discovery には parseProviderMetadata を追加しました。必須メンバーと既知の任意メンバーの型、エンドポイントの HTTPS URL、期待した issuer との文字列の完全一致を検証します。未知の拡張メンバーは保持します。Discovery URL の構築時にも、issuer が HTTPS URL であり、クエリー、フラグメント、資格情報を含まないことを確認します。これらは移植元にはない検証です。

Discovery の検証は受信値の形式と issuer の照合に限ります。取得先やエンドポイントを信頼する設定、ネットワーク接続の制限、キャッシュ、認可コードフローでの token_endpoint の必須確認、ID Token のクレーム検証は呼び出し側の責務です。ログインや秘密情報の処理は追加していません。

受け入れ条件の「対象外の認証結果を拒否する」「署名の改変を検出する」に向けた部品単位の検証として、公開テストベクター、署名不一致、不正入力、issuer 不一致を確認します。これだけで本人確認やセッション確立の受け入れ条件を満たしたとはしません。

対象のテストは `pnpm exec vitest run packages/jws/test packages/pkce/test packages/oidc-discovery/test`、型は `pnpm run typecheck`、依存境界は `pnpm run check:boundaries` で確認できます。移植時には Node.js 26.12.1 と pnpm 11.25.0 で成功しました。指定の Node.js 24.24.0 での確認と全体の `pnpm run check` は統合時に行います。

### Broker の OIDC RP 部品

Broker の [RP 検証](../../apps/broker/src/http/oidc-rp.ts)は jws に依存し、署名検証後に iss、sub、aud、azp、hd、nonce、exp、iat と任意の nbf を確認します。issuer、クライアント ID、許可ドメイン、署名方式、信頼済みの鍵集合は呼び出し側が明示し、空の設定を拒否します。ID トークンから鍵や接続先を選びません。時刻の許容差やトークンの最大経過時間には既定の値を設けていません。

この部品では aud を対象クライアント一つに限定し、文字列または要素が一つの配列だけを受理します。azp があれば同じクライアントとの一致を要求します。返す本人情報は issuer と subject だけで、既存 Human Principal との照合もこの組の完全一致に限ります。メールアドレスの変更や一致で本人の対応は変わりません。未登録や重複した本人情報から Human を選びません。

`pnpm exec vitest run apps/broker/test/oidc-rp.test.ts` は、実行時に RSA 鍵を生成する擬似 OP を使い、正常な本人照合と署名・クレーム・設定不備の拒否を検査します。ネットワーク、Google の実認証、セッションや Grant の作成は含みません。Discovery と JWKS の取得・更新、認可コード交換、state と nonce の保存・一回限りの消費、信頼設定と Human の許可範囲は後続の統合で扱います。authlib の厳格なヘッダープロファイルを維持しており、実 Google OP との互換性は未確認です。

[残りの標準パッケージ](../design/platform.md#標準規格の実装を共有する範囲)は利用する機能と一緒に取り込み、移植元、変更点、検証結果を記録します。

## Rust の HTTP 署名

[mitomein-httpsig](../../crates/mitomein-httpsig/) は、32 バイトの seed の生成、公開鍵の導出、AKP の Thumbprint、署名基底、Content-Digest、ML-DSA-65 署名を提供します。公開 CLI コマンドにはまだ接続していません。Broker は Rust の署名を以下の検査で検証します。[共有フィクスチャ](../../fixtures/httpsig/README.md)に再生成手順と対象範囲を記録しています。

暗号プリミティブは次の候補の公開 API と feature を比較し、`fips204 =0.5.0` を選びました。速度の優劣や第三者監査の有無は、この比較では評価していません。

| 候補 | 確認した API と選定上の違い |
| --- | --- |
| [fips204 0.5.0](https://docs.rs/fips204/0.5.0/) | seed からの鍵生成、乱数 32 バイトを指定する署名、context を指定する検証を提供する。ML-DSA-65 のみを feature で有効にでき、秘密鍵を drop 時に消去する |
| [RustCrypto ml-dsa 0.1.3](https://docs.rs/ml-dsa/0.1.3/) | seed からの鍵生成、決定的署名、乱数生成器を指定する署名を提供する。秘密鍵の消去には zeroize feature を有効にする。複数のパラメーター集合を型で区別する |

両候補で必要な署名は表現できます。今回はパラメーター集合を feature で絞れ、OS から取得した乱数を署名へ直接渡せる fips204 を採用しました。ACVP の ML-DSA-65 keyGen 全 25 件で公開鍵と展開済み秘密鍵が一致し、external/pure sigVer 全 15 件で有効・無効の結果が一致しています。RustCrypto の同じベクターでの実行比較は行っていません。

署名側のプロファイルは、メソッド、完全な HTTPS URI、本文がある場合の Content-Digest を対象とします。`created`、`expires`、`nonce`、AKP Thumbprint の `keyid`、`alg="ml-dsa-65"`、`tag="mitomein-v1"` を含め、ラベルは `sig1` とします。POST には本文を必須とし、空の本文と本文なしを区別します。URL の正規化で送信先が変わる入力、改行、Structured Fields の範囲外の値、不正な期限は署名前に拒否します。

本番用の署名には OS の乱数を使う hedged モードを指定でき、フィクスチャには決定的モードを明示します。context は空に固定し、別方式への後退はありません。seed の保持先、セッションとの結び付け、時刻許容差、最大有効期間、nonce の消費はこの crate で決めません。ローカル workerd との相互運用は以下の独立した検査で確認します。公開ベクターの一致だけを本番導入の根拠にはしません。

### ローカル workerd での HTTP 署名

`pnpm run test:httpsig:workerd` は、Rust の[共有フィクスチャ](../../fixtures/httpsig/README.md)を TypeScript の標準パッケージで検証する独立した Worker を起動します。Vite で検査用のエントリーポイントだけをメモリー上にまとめ、Miniflare の dispatchFetch で呼び出します。Broker の配布物、経路、D1、認証設定は変更せず、デプロイもしません。テスト用の公開済み seed 以外の秘密情報は不要です。

2026-12-13 に、基点 e9eb60e924348a48f6656655f0b224b70701dbb6cf40a9103f1b6204bb5b97c0 に追加した検査を Linux x64、Node.js 26.12.1、pnpm 11.25.0 で実行しました。Miniflare 5.20261019.2-beta と workerd 1.20261019.1 は lockfile で固定しています。compatibilityDate は Broker と同じ 2026-10-01 とし、この検査には webcrypto_modern_algorithms フラグを明示しています。同じ版と日付でフラグを外した単独の import 検査は NotSupportedError（Unrecognized key import algorithm）で失敗しました。本番 Broker にも同じ互換性フラグを設定しています。

workerd 自身の Web Crypto による AKP の import、ML-DSA-65 の検証、Thumbprint と digest の計算に成功しました。正常な GET、POST、空本文 POST を受理し、メソッド、URL、本文、署名、keyid、alg の改変と別の公開鍵を拒否しました。本文だけの改変では、署名自体は有効でも digest の照合で拒否することを確認しました。Node の同じフィクスチャ検査は通常の vitest に含みますが、workerd の対応確認とは区別します。

ML-DSA の import 失敗や正常系の検証失敗はコマンドの失敗になり、未対応を理由にスキップしません。暗号のモックや Node の代替実装は Worker に含めません。異なるランタイムで未対応となった場合は、互換性フラグとランタイムの版を再確認し、対応版の workerd で再検証する必要があります。弱い署名方式への切り替えは行いません。

この独立した部品検査は保存済みの Rust 署名とローカル workerd の相互運用に限ります。Broker の経路と再送防止は次の検査で確認します。CLI のネットワーク送信、実環境の Workers、ログインと鍵の結び付けは未確認であり、MVP の署名に関する完了条件全体を満たしたとは扱いません。

### Broker と Console のローカル統合検査

`pnpm exec vitest run apps/broker/test/e2e/broker.test.ts` は、本物の Broker とローカル workerd/D1 を一度起動し、全マイグレーションを適用します。時刻と GitHub の解決は Node 側の service binding、OP は実行時に生成した RSA 鍵を使う擬似サービスです。外向き fetch は OP のオリジンだけを受け付け、それ以外を拒否する構成であり、実サービス、秘密、デプロイは使いません。

2026-12-13 に、`6c0a754c1d2cb489608325cfe69b0807019704ea7a05814c1ff137c9218f077e` の検査を Linux x64、Node.js 26.12.1、pnpm 11.25.0、Miniflare 5.20261019.2-beta、workerd 1.20261019.1 で実行し、全手順が成功しました。compatibilityDate は 2026-10-01、フラグは webcrypto_modern_algorithms です。OIDC、申請、Console 判断、試験補助と署名 workerd の関連検査も合わせて、8 ファイルの 187 テスト、依存境界と型検査が成功しました。

Console の認可コードフローと Cookie によるセッション照会、署名付き Permit、Console の実際の解析関数による一覧・詳細・承認、承認後の署名付き照会を確認しました。古いハッシュは 409、同じ委譲権限を持つ別人は 404、Origin 欠落は 403 となり、申請は pending のままで Grant は増えません。同一 nonce の並行再送 8 件は一件だけ受理しました。承認・拒否・取り消しの競合は一件だけが成功し、勝者が承認なら Grant は一件、それ以外ならゼロでした。承認だけの並行送信でも一件の Grant だけが永続化されました。拒否後の承認、GitHub 解決失敗からの Grant 作成も防ぎ、未設定の本番依存は登録済みの全 API で 503、healthz で 200 を返しました。

初回に検出した workerd の fetch 互換性問題は、OIDC クライアントを manual redirect モードと正しいグローバル receiver に変更して修正しました。fetch 自体は置き換えていません。Discovery、token、JWKS の各応答のリダイレクト拒否を workerd で確認し、Node の擬似エンドポイントでは各経路の全 3xx ステータスを拒否しました。Worker の外向き通信は OP だけに限定し、許可しない宛先への検査用要求も outbound service 内で拒否しました。

検査クライアントの dispatchFetch にも manual モードを明示しています。開発途中にこれがなく、302 を追跡した Node が `op.test` の DNS 解決を試みて ENOTFOUND になったためです。修正後の成功した実行は、OP の認可操作も Node 内の擬似サービスへ直接渡し、外部への追跡を行いません。指定の Node.js 24.24.0、実 OP、GitHub App、リモート D1/Workers、ブラウザ操作、H1/H3/H6 の管理手段、Credential の発行・失効と全体の `pnpm run check` は、この検査では未確認です。

### Console からの CLI セッション個別失効

`pnpm run test:console:cli-sessions` は実 Chrome、実 Rust CLI、Broker/workerd とローカル D1 を接続します。OP、GitHub、TLS だけを合成し、workerd の静的アセット配信でビルド済み Console と `_redirects`・`_headers` を読み込みます。外向き通信と本番の秘密は使いません。操作と再実行の条件は [Console の検証手順](../../apps/console/README.md#ローカルでの検証)に記載しています。

2026-12-28 に、基点 `ff11785` に追加した検査を Linux x64、Node.js 24.24.0、Chrome 159.0.8154.58、Rust 1.99.0-nightly と固定版 Miniflare/workerd で実行しました。同名で期限の異なる2セッションから発行した後、Drawer のキャンセルでは変更せず、完全な ID で指定した1件だけを失効しました。その CLI は発行を拒否されて子プロセスを起動せず、他方の CLI は発行を継続できました。直リンクと再読込の 200 応答と CSP、再読込後の対象除外、Console セッションを actor とする監査記録、配信済みトークンの失効を成功扱いしない表示、秘密の非保存も確認しました。実 Google、実 GitHub、リモート D1/Workers、実端末紛失後の操作は未確認です。

### CLI Session の同一性と委譲非継承

コミット `09314ef152c7aea5638fbf417df7350962c63cf5` の `scripts/check-cli-session-identity.mjs` を Linux x64、Node.js 24.24.0、pnpm 11.25.0、Rust 1.99.0-nightly（12c36e253）、固定版 Miniflare/workerd で実行し、成功しました。実 CLI と Broker/workerd/D1 に試験専用 HTTPS で接続し、同じ保存名で再ログインした新セッションは旧 Session 限定 Policy では Deny、本人が全 CLI 向け Policy を作成すると発行可能になることを確認しました。

合成の旧鍵のコピーを使った要求と、Console API で失効した新セッションの要求は Broker が拒否し、どちらも新たな Grant・発行・子プロセス起動がありませんでした。Policy が有効なままでもセッション失効が優先されます。構文検査、依存境界検査、既存の再利用 12 シナリオ、Broker のログイン・委譲関連 4 ファイル 81 テストも成功しました。再実行は `pnpm run test:cli:session` です。実 OP、実 GitHub の発行・トークン失効、リモート Workers/D1、端末の隔離は未確認で、公開設定や秘密にはアクセスしていません。

### CLI と workerd の統合検査記録

2026-12-13 に、基点 `b2067af24954adfba9ca6a30d15272c864375cdbfb9b6b87ee7fc52033f45f95` へ追加した `pnpm run test:cli:workerd` を Linux x64、Node.js 26.12.1、pnpm 11.25.0 で実行しました。Miniflare 5.20261019.2-beta、workerd 1.20261019.1、compatibilityDate 2026-10-01、webcrypto_modern_algorithms で成功しました。Rust の driver は Cargo.lock を固定してオフラインでビルドします。同じ環境で `pnpm run check` も成功し、35 ファイル・3061 テスト、Rust のフォーマット・Clippy・テスト、CLI/workerd 検査、ビルドとデプロイの dry run を通過しました。Rust は 1.99.0-nightly（12c36e253）です。

[CLI の検査範囲](cli.md#rust-とローカル-workerdd1-の統合)に記した Permit、Console 承認後の実行、recipient の失効報告、二回目の取得拒否、拒否後の起動阻止、八件並行の署名再送、取得応答喪失時の重複発行防止、stdout と D1 のトークン非保存を確認しました。資格情報と失効確認は合成です。指定版 Node.js 24.24.0、TLS、本番 CLI Transport、ログイン、実 OP/GitHub、リモート Workers/D1 は未検証です。

### Broker の署名付きセッション経路

`createBroker` は保存層、公開 HTTPS オリジン、時刻許容差、署名の最大有効期間を明示的に受け取ります。署名経路は方式と必須対象、keyid から引いた有効な CLI セッション、本文の SHA-256、署名の順に確認し、最後に保存層で nonce を一回だけ消費します。受理した GET /v1/session はセッションの識別情報と有効期限（Workload Session と CLI Human Session のうち早い方）だけを返し、Grant や Credential を作りません。設定や保存層の欠落は 503、認証失敗は 401、使用済み nonce は 409 です。本番のエントリーポイントにはテスト用の設定やセッションを含めません。

`pnpm exec vitest run apps/broker/test/signature.test.ts apps/broker/test/signature-workerd.test.ts` は、Rust の正常・改変フィクスチャ、必須対象とパラメーター、時刻、セッション失効、設定欠落、無効な署名が nonce を消費しないことを確認します。Node では同じマイグレーションと SQL を node:sqlite で実行します。workerd の検査は本物の Broker ハンドラーとローカル D1 を使い、Rust の三つの正常要求と六つの改変、無効な署名の後の並行再送八件のうち一件だけの受理を確認します。DB は検査ごとに分離し、外部サービス、実秘密、デプロイを使いません。

2026-12-13 に Node.js 26.12.1、pnpm 11.25.0、上記の固定版 Miniflare と workerd で成功しました。検査 Worker と本番の配布設定に webcrypto_modern_algorithms を明示しています。この時点で未確認だったログインと鍵の結び付けは、現在は上記の CLI 統合検査で扱います。配備先の D1・設定と実環境での動作は、その環境の検証記録で別に確認します。
