# ゲスト登録専用の鍵所持証明（ローカル試作）

[今後の拡張](README.md) · [Hyper-V の登録契約](hyperv-registration.md) · [Workload Identity](workload-identity.md)

## 目的と登録との境界

Linux CLI の `guest-key registration-pop --store-dir` は、既存ゲスト鍵で登録専用の短命 challenge に署名します。本人が Console から別経路で受け取る値の形式をローカルで試すための機能です。[本人 Console の challenge 発行と登録](hyperv-registration.md#console-本人によるゲストの登録-api)に使う7メンバーの入力を受け取れます。Windows サービスとの通信には接続していません。`init` を暗黙に呼ばず、鍵がない場合や保存領域が安全でない場合は拒否します。

Broker の内部検証部品は、この署名と期待した対象の一致だけを確認します。返す `GuestRegistrationPoP` 自体は `HypervGuestEnrollment` や登録用の `Evidence` ではありません。本人の認証、challenge の発行元・単回消費、親ホスト登録の現在有効性は呼び出し側の責務です。この試作は保存状態を増やさず、同じ署名の再検証を防ぎません。

## 本人が別に確認すること

本人は対象ゲストで実 UID と鍵の Thumbprint 全桁を確認し、その VM と Console で選ぶ登録ホスト ID の対応を別経路で確認する必要があります。CLI は UID を入力から受け付けず、実 UID と実効 UID が一致する場合だけ既存鍵で署名します。同じ UID のプロセスと root から鍵を隔離する保証はありません。

署名が成功しても、ホストが VM 内の署名者 UID を観測したとは扱いません。登録契約の `verifyGuest` 成功には、本人承認に加えて指定ホスト上の VM と鍵の対応確認が必要です。登録への接続では、下記の登録専用ホスト観測を別に要求する契約とします。PoP だけで対応確認を代替しません。認証済み Console Session と明示確認を要求する[内部登録検証者と原子的保存](hyperv-registration.md#ゲスト登録の内部確認と原子的保存)は実装されていますが、公開 router・UI は接続済みですが、ホストサービスへの接続は保留しています。利用時に Windows が Hyper-V Socket から得た VM ID と稼働状態を検証する契約は維持します。

## 入出力と署名対象

標準入力は最大4096バイトの JSON オブジェクトです。許可するメンバーは次の七つだけで、未知のメンバー、任意の署名対象、UID や公開鍵の指定は受け付けません。鍵の保存先は明示した絶対パスであり、CLI Session の保存先は参照しません。

| メンバー | 制約 |
| --- | --- |
| brokerOrigin | 正規の HTTPS origin。資格情報、パス、クエリー、fragment を含まない |
| challenge | 32バイト乱数のパディングなし正規 Base64url |
| issuedAt | 非負整数の Unix 秒。署名時刻以下 |
| expiresAt | issuedAt より後かつ署名時刻より後。期間は最大300秒。JavaScript の安全な整数範囲 |
| host | 親ホスト登録 ID。空白を除く ASCII、1〜256バイト |
| vm | VM ID。同上 |
| workload | Workload 識別子。同上。CLI Session を作成しない |

署名対象は次の固定順の UTF-8 JSON 配列です。オブジェクトを含まず、検証側は受領 bytes 自体を検証します。ML-DSA-65 の pure モード、空 context、OS 乱数を使う hedged 署名に固定します。domain は利用時の環境証言や HTTP 要求署名とは異なります。

| 位置 | 値 |
| --- | --- |
| 0 | mitomein-hyperv-guest-registration-v1 |
| 1〜4 | brokerOrigin、challenge、issuedAt、expiresAt |
| 5〜6 | host、vm |
| 7 | 実 UID。0〜4294967295の整数 |
| 8 | workload |
| 9 | 既存鍵から導出した1952バイトの ML-DSA-65 公開鍵の正規 Base64url |

標準出力は payload、signature、uid、thumbprint の四メンバーです。payload は署名対象 bytes、signature は3309バイトの署名を、それぞれ正規 Base64url で表します。thumbprint は RFC 9964 AKP の RFC 7638 Thumbprint です。検証側は公開鍵をこの用途に固定した公開 JWK へ変換し、指紋を再計算します。秘密鍵や seed、CLI の認証情報は出力しません。packet は登録先と識別情報を含むため、永続ログや URL へ転記しません。

## 登録専用ホスト観測との非接続照合

[内部照合部品](../../apps/broker/src/domain/hyperv-guest-observation.ts)は、本人が別経路で得た Thumbprint 全43文字と確定した対象、PoP、同一本人の現在有効な親ホスト登録、登録専用署名観測を照合します。現在の親鍵は既存 registry の `resolveHost` で解決し、packet に含まれる鍵や試験用のピンを信頼しません。返す値は登録許可や利用時 Attestation とは別の型です。内部登録検証者が、本人の明示確定と保存済み challenge・固定対象の対応も確認した場合に限り、登録用の確認情報へ変換します。

ホストサービスは構成時に本人が登録した親登録 ID・鍵と対象 Broker origin へ固定します。VM ID は Hyper-V Socket の accept と inventory の VM ID・Running の一致からのみ得ます。ホストが署名するのは、その VM 観測と署名済み PoP の digest の対応です。UID や署名プロセスを直接観測したこと、中継を排除したことは主張しません。このサービスの製品実装・接続は未実施です。

署名対象は次の固定順の UTF-8 JSON 配列です。受信した原 bytes を P-256 ECDSA/SHA-256、64バイトの P1363 署名で検証し、再シリアライズした bytes へ置き換えません。

| 位置 | 値 |
| --- | --- |
| 0 | mitomein-hyperv-guest-observation-v1 |
| 1〜4 | brokerOrigin、親ホスト登録 ID、観測した VM ID、challenge |
| 5 | popDigest |
| 6〜7 | observedAt、validUntil。非負整数の Unix 秒 |

popDigest は固定配列 `[用途文字列, payload, signature]` の JSON UTF-8 bytes の SHA-256 を小文字64桁 hex で表します。用途文字列は `mitomein-hyperv-guest-pop-digest-v1`、残り二つは上記 PoP 検証が受理した正規 Base64url 文字列そのものです。照合部品は全入力を非同期処理の前に複製し、検証と digest に同じ snapshot を使います。

観測時刻は challenge 発行以降かつ検証開始時刻以前、期限は観測時刻より後、観測から最大300秒かつ challenge 期限以内とします。暗号処理と親登録照会の後にも時計を読み、最短期限に達していた場合や時計が戻った場合は拒否します。返値には最短期限と検査時刻を残します。親解決やこの照合は有効性の予約ではありません。内部の registry と0015の保存処理が、本人の現在 Session・親・challenge・対象・期限の再検査、単回消費と登録監査の原子的確定を別に行います。

#146 の試験用 host・用途・一時鍵ピンをこの契約へ流用しません。実機結合の成功と、本部品による現在登録への照合・本人の最終確認・保存の成立は別々の検証範囲です。

## ローカル検証

`pnpm run test:guest-registration-pop` は Linux 上で実 CLI をビルドし、一時領域に作る合成ゲスト鍵を使って出力を実 Broker 内部部品で検証します。Node の実 Web Crypto を使用し、暗号のモックや別方式への後退はありません。正しい鍵との一致、署名対象全要素・期待対象・署名の改変、期限切れ、不正入力、鍵不在・権限不備の拒否と既存鍵の非変更を確認します。

この検査は Rust と Node の相互運用に限り、workerd、実ゲスト鍵、Windows、Hyper-V 実機、本人による対応確認、Console、D1、公開 router、本番は対象外です。別の `test:console:hyperv-guests` が、画面から得た JSON と実 CLI の署名、合成のホスト観測、公開 router・workerd/D1 の結合を確認します。MVP の署名改変拒否に関する部品検証であり、本人登録や発行経路の完了条件を満たしたとは扱いません。

`apps/broker/test/hyperv-guest-observation.test.ts` は Node.js 24.24.0 の実 ML-DSA-65・P-256 署名と既存 registry の SQLite 上の親照会を使います。別対象・鍵・指紋・用途・origin・challenge・digest、署名改変、期限切れ、検証中の時計進行、親解除・照会失敗、入力変更を拒否または snapshot に分離し、登録・権限・Session が作成されないことを検査します。実ホストからの観測、実機、workerd、原子的な保存時再検査はこの検査の対象外です。
