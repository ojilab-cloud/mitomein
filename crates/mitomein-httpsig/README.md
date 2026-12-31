# mitomein-httpsig

Mitomein の ML-DSA-65 プロファイルで HTTP 要求に署名する Rust crate。[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) の署名基底、[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) の Content-Digest、[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) の AKP と [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) の Thumbprint、[FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) の ML-DSA-65 署名を扱う。

採用する規格の範囲は [Workload の署名規格](../../docs/contracts/cryptography/index.html#workload-signature-standards)、Broker が要求に課す検証は[セッション中の要求の検証](../../docs/contracts/workload/index.html#request-verification)が定める。

## 提供する範囲

公開 API は [src/lib.rs](src/lib.rs) が定義する。

- `SessionKey` は 32 バイトの seed を保持する。`generate` は OS の乱数から seed を得る。乱数を得られない場合は代替せずに失敗する。`from_seed` は既存の seed を取り込む。
- `SessionKey` は seed から公開鍵、AKP 形式の公開 JWK、その Thumbprint である `key_id` を導出する。seed は破棄時に消去する。`Debug`、直列化、複製、ファイルへの保存は実装しない。
- `SessionKey::sign` は、空の context の pure ML-DSA-65 でバイト列に署名する。`SigningMode::Hedged` は OS の乱数を使う。`SigningMode::Deterministic` は乱数入力をゼロにし、同じ入力から同じ署名を作る。
- `Request::prepare` は、後述のプロファイルで Signature-Input のパラメーター、署名基底、Content-Digest を組み立てる。`SessionKey::sign_request` はその署名基底に署名し、送信するフィールド値を返す。
- `content_digest` は、渡したバイト列だけをハッシュして `Content-Digest` の値を返す。
- `verify` は、空の context で ML-DSA-65 の署名を検証する。テストと相互運用のための部品であり、セッションの認可は判定しない。
- `Error` は要求の内容、seed、認証用のフィールドを含まない。

## 署名プロファイル

`Request::prepare` は次の署名だけを組み立てる。一般の RFC 9421 コンポーネントは解釈しない。

- 署名対象は `@method` と `@target-uri` である。本文がある場合は `content-digest` を加える。空の本文と本文なしを区別する。
- パラメーターは `created`、`expires`、`nonce`、`keyid`、`alg`、`tag` をこの順に持つ。`keyid` は AKP の Thumbprint、`alg` は `ml-dsa-65`、`tag` は `mitomein-v1` である。
- Dictionary のラベルは `sig1` である。
- `Content-Digest` の方式は `sha-256` である。

`Request` の値は実際に送信する要求を表す必要がある。署名した後に URL を書き換えない。crate は時計、有効期間、nonce、送信先を暗黙に選ばない。

次の入力は、署名する前に `Error::InvalidRequest` で拒否する。

- 空のメソッド、大文字の英字・数字・token の記号以外を含むメソッド
- HTTPS の絶対 URI でない送信先、資格情報またはフラグメントを含む送信先
- URL として正規化すると文字列が変わる送信先（既定ポートの明示、大文字のホスト名、省略したパス、`..` を含むパスなど）
- 空白、制御文字、ASCII 以外の文字、または不正なパーセント符号化を含む送信先
- `expires` が `created` 以下の期限、Structured Fields の整数の範囲を超える `expires`
- 空、または制御文字（改行を含む）や ASCII 以外の文字を含む `nonce` または `keyid`
- 本文のない POST

`nonce` と `keyid` に含まれる `"` と `\` はエスケープする。送信先のパーセント符号化は書き換えない。

## 保証しない範囲

この crate は、信頼の確立、鍵の永続化、有効期間の選択、再送の防止を行わない。呼び出し側が時刻と新しい nonce を渡し、Broker がその方針を適用する。seed の保持先、セッションとの結び付け、時刻の許容差、最大有効期間、nonce の消費はこの crate で決めない。`from_seed` に渡した seed の複製を消去するのは呼び出し側の責務である。

context は空に固定し、別の方式へ後退しない。公開ベクターとの一致だけを本番導入の根拠にしない。

## 依存と利用元

外部の crate は [Cargo.toml](Cargo.toml) で版を固定し、推移的依存は `Cargo.lock` で固定する。fips204 は ML-DSA-65 の feature だけを有効にする。workspace の lint 設定で `unsafe` を禁止している。[依存境界検査](../../scripts/check-boundaries.mjs)は、外部 crate の版が固定されていることを確認する。

`apps/cli` が path 依存で利用する。CLI はログインのたびに `SessionKey::generate` で鍵を作り、[Broker への要求](../../apps/cli/src/broker/mod.rs)を `SigningMode::Hedged` で署名する。seed の保存と読み出しは CLI が担う。

## 暗号実装の選定

暗号プリミティブは、次の候補の公開 API と feature を比較し、`fips204 =0.5.0` を選んだ。速度の優劣と第三者監査の有無は、この比較では評価していない。

| 候補 | 確認した API と選定上の違い |
| --- | --- |
| [fips204 0.5.0](https://docs.rs/fips204/0.5.0/) | seed からの鍵生成、乱数 32 バイトを指定する署名、context を指定する検証を提供する。ML-DSA-65 だけを feature で有効にでき、秘密鍵を drop 時に消去する |
| [RustCrypto ml-dsa 0.1.3](https://docs.rs/ml-dsa/0.1.3/) | seed からの鍵生成、決定的署名、乱数生成器を指定する署名を提供する。秘密鍵の消去には zeroize feature を有効にする。複数のパラメーター集合を型で区別する |

どちらの候補でも必要な署名を表現できる。パラメーター集合を feature で絞れることと、OS から取得した乱数を署名へ直接渡せることから fips204 を採用した。RustCrypto の実装を同じベクターで実行した比較は行っていない。

## 検証

- [tests/acvp.rs](tests/acvp.rs) は、NIST ACVP の ML-DSA-65 keyGen 全 25 件で公開鍵と展開済み秘密鍵が一致することを確認する。external/pure の sigVer 全 15 件では、指定された context での有効・無効の結果が一致することを確認する。sigVer には空でない context の例が含まれるため、このテストは `verify` ではなく fips204 の API を直接使う。
- [tests/signing.rs](tests/signing.rs) は、[共有フィクスチャ](../../fixtures/httpsig/README.md)を再生成した結果が格納済みのファイルとバイト単位で一致することを確認する。フィクスチャの正常 3 件の受理と改変 6 件の拒否、署名基底と Content-Digest のバイト列、文字列のエスケープ、署名プロファイルの節に挙げた入力の拒否、空でない context で作った署名の拒否も確認する。新しく生成した鍵では、hedged 署名が毎回異なること、別の鍵・改変したメッセージ・長さの異なる鍵と署名を拒否すること、決定的モードが再現することを確認する。
- [examples/generate-fixtures.rs](examples/generate-fixtures.rs) は共有フィクスチャを出力する。生成処理は [tests/support/mod.rs](tests/support/mod.rs) にあり、公開済みの固定 seed と決定的モードを使う。

リポジトリのルートで `cargo test --locked -p mitomein-httpsig` を実行する。`pnpm run check:cli` は workspace 全体のフォーマット、Clippy、テスト、ビルドを確認する。準備と共通検査は[開発手順](../../CONTRIBUTING.md)に従う。

TypeScript の検証側との相互運用は、[@mitomein/http-message-signatures](../../packages/http-message-signatures/README.md) のテストが共有フィクスチャで確認する。workerd での検査は[Broker の署名付きセッション経路の検査](../../docs/verification/testing/local-checks.html#signed-session-route)に従う。これらは部品の検証であり、セッション、時刻、再送の確認を含む認証全体の完了を示さない。

## 第三者の素材

ACVP のテストが読む `fixtures/httpsig/acvp/` のベクターは、NIST ACVP-Server の固定コミットから抽出したものである。抽出の範囲と再取得の手順は[共有フィクスチャの ACVP の節](../../fixtures/httpsig/README.md#acvp)に記録している。ベクターには [NIST の通知全文](../../fixtures/httpsig/acvp/LICENSE.md)が適用され、Mitomein の MIT-0 ライセンスで置き換えない。
