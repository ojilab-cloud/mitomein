# Windows サービスは本人確認の何を検証できるか

[Windows ホストの実機試験](hyper-v.md)では、対話アプリが Windows Hello で本人を確認し、同じログオン中に通常の本人確認結果を再利用できた。専用サービスはその場にいない。対話アプリから成功という値を受け取るだけでは、同じユーザーで動く別のプロセスが送った値と区別できない。

ここでは [通常の本人確認](../extensions/authentication-freshness.md)を対象に、Windows の公開 API と WebAuthn の仕様を比較する。サービスとの接続や新しい資格情報の登録はまだ試していない。

## 接続相手の確認と本人確認を分ける

[Windows サービス](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services)は対話ユーザーに直接画面を表示できない。対話アプリとサービスの間に[名前付きパイプ](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)を設け、アクセス制御リストにログオン SID を指定すれば、別のログオンからの接続を制限できる。だが、対象のログオンから接続できることは、本人が確認に応じた証拠ではない。

| 対話アプリから受け取るもの | サービスが確認できる範囲 |
| --- | --- |
| [UserConsentVerifier](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier) の結果 | 結果は列挙値で、サービスが送った乱数に対する署名はない。既存の実機試験の成功値をそのまま信頼できない |
| [KeyCredential の署名](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredential.requestsignasync) | 登録した鍵で指定のデータに署名したことは検証できる。返された署名自体に今回の本人確認の有無を示すフラグはない |
| [WebAuthn の応答](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_assertion) | 認証器が報告した本人確認の有無と、今回サービスが要求した内容を一つの署名で検証できる。登録時にどの認証器の鍵を信頼したかが前提になる |

## WebAuthn で確認できること

[WebAuthn の認証器の処理](https://www.w3.org/TR/webauthn-3/#sctn-op-get-assertion)では、本人確認が必須なら、資格情報の利用に同意する操作に本人確認を含めなければならない。署名対象は[認証器データ](https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data)とクライアントデータのハッシュを連結したものになる。認証器データには相手先の識別子（RP ID）のハッシュ、利用者の存在を示す UP、本人確認を示す UV が入る。

一方、Windows のネイティブ API では[クライアントデータ](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_client_data)を呼び出し側が渡す。対話アプリから受け取った origin が署名の対象でも、そのアプリが信頼できるブラウザーだとは分からない。本人確認を必須にするよう依頼したという自己申告も、署名された UV の代わりにはならない。

## Broker を検証主体にする案

第一候補は、Broker が WebAuthn の相手先（Relying Party）になり、ブラウザーを通じて[応答を検証する](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion)方式である。Windows サービスが直接検証する方式と違い、ホストごとに本人確認の公開鍵を登録し、検証器を配布する必要がない。Windows 固有の観測はサービスに残す。

1. Broker が一回限りの乱数を発行する。本人、ホスト登録、ログオン世代、通常の本人確認という用途、期限を要求に結び付ける。ホストとログオン世代には、ブラウザーの申告ではなく登録したサービスからの証言が必要になる。
2. Broker は本人に登録済みの公開鍵で署名を検証する。資格情報 ID、RP ID のハッシュ、UP と UV、クライアントデータの種類、origin、乱数を照合する。応答と一緒に渡された公開鍵は採用しない。
3. 本人確認を始めた時点と同じホストとログオン世代であることを改めて確認し、一度だけ結果を受理する。停止、切断、世代不明、期限切れで保留中の要求を破棄する。受理後も、サービスの再起動をまたいで再利用できないようにする。[既存の期限と破棄条件](../../scripts/hyperv-peer/service-uv/README.md)を、Broker に検証を移しただけでは満たせない。

別の端末でブラウザーを開いて本人確認を済ませた場合でも、正しい署名が返ることはある。同期したパスキーや端末間の認証を許すか、本人が対象ホスト上で確認したことまで求めるかで、登録時に必要な証拠が変わる。RP ID や origin の一致を物理ホストの一致とは扱わない。

## 未確認の条件と採用の限界

- **登録**：同じユーザーで動く別のプロセスが、任意の鍵を登録できてはならない。プラットフォーム認証器を要求する設定だけで、登録鍵が当該ホストの Windows Hello に属することをサービスが確認できるとは限らない。物理 TPM によるホスト証言と本人確認の資格情報は別に扱う。
- **鮮度**：一回限りの乱数は古い署名の再利用を防ぐ。新しい署名のたびに Windows が画面を表示し、本人が新たに操作したことまで証明するものではない。実機では連続した要求、取消、本人確認を必須としない要求を比較し、操作なしで受理条件を満たす応答が返らないかを調べる必要がある。
- **同意の対象**：正規の画面でも、別のプロセスが別の目的で本人確認を開始した可能性がある。資格情報の利用への同意から、特定のリポジトリや操作を本人が確認したとは推定しない。この案を都度の本人確認や操作の承認には用いない。

## Chrome の仮想認証器で確認したこと

[隔離した結合試験](https://github.com/ojilab-cloud/mitomein/pull/201)では、外部通信を遮断し、Chrome 159 のサンドボックスを有効にして仮想のプラットフォーム認証器を使った。ブラウザーの標準 API でテスト用の資格情報を登録し、登録時に保存した公開鍵と Node.js 24 の Web Crypto で認証応答を検証した。ES256 の署名は [WebAuthn の DER 形式](https://www.w3.org/TR/webauthn-3/#sctn-signature-attestation-types)から Web Crypto が受け取る固定長形式に変換した。

- **署名が正しくても拒否した例**：同じ RP ID の別ポートからの応答、期待した origin だが別の origin のページに埋め込まれたフレームからの応答、UP または UV がない応答を区別できた。認証器が署名した後に UV を付け足すと、署名の検証に失敗した。
- **一回消費**：同じ応答を並行して 8 件検証し、1 件だけを受理した。消費済みの乱数に対して新しく署名し直しても拒否した。新しい乱数での成功を含めて受理は 2 件、並行検査とは別に理由を確認した拒否は 19 件だった。
- **限界**：自己登録した試験鍵と単一プロセスのメモリを使った。本人への鍵の登録、Windows Hello の操作、期限切れ、複数の Worker 間の一回消費、ログオン世代との結合は検証していない。
