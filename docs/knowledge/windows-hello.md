# Windows の本人確認と WebAuthn の公開仕様

対話アプリが得た本人確認の結果を、その場にいない Windows サービスや Broker がどこまで検証できるか調べた際に参照した Windows の公開 API と WebAuthn の仕様を、出典つきで記す。出典は、2026-12-29 に調査記録（#199）をまとめた時点のものである。特定の端末や試験環境での観測と、検討した検証案は[調査記録](../evidence/hyperv/windows-hello.md)に置く。対話アプリの結果を信用できる範囲の判断は [UV-02](windows-hyper-v/logon.md#uv-02) に整理している。

## サービスと対話ユーザーの接続

- [Windows サービス](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services)は、対話ユーザーに直接画面を表示できない。
- 対話アプリとサービスの間に[名前付きパイプ](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)を設け、アクセス制御リストにログオン SID を指定すれば、別のログオンからの接続を制限できる。しかし、対象のログオンから接続できることは、本人が確認に応じた証拠ではない。

## 対話アプリから受け取る結果とサービスが確認できる範囲

| 対話アプリから受け取るもの | サービスが確認できる範囲 |
| --- | --- |
| [UserConsentVerifier](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier) の結果 | 結果は列挙値で、サービスが送った乱数に対する署名はない。[既存の実機試験](../evidence/hyperv/host-guest-authentication.md#windows-のログオンと本人確認)の成功値をそのまま信頼できない |
| [KeyCredential の署名](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredential.requestsignasync) | 登録した鍵で指定のデータに署名したことは検証できる。返された署名自体に今回の本人確認の有無を示すフラグはない |
| [WebAuthn の応答](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_assertion) | 認証器が報告した本人確認の有無と、今回サービスが要求した内容を一つの署名で検証できる。登録時にどの認証器の鍵を信頼したかが前提になる |

## WebAuthn の署名対象と本人確認

- [WebAuthn の認証器の処理](https://www.w3.org/TR/webauthn-3/#sctn-op-get-assertion)では、本人確認が必須なら、資格情報の利用に同意する操作に本人確認を含めなければならない。
- 署名対象は、[認証器データ](https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data)とクライアントデータのハッシュを連結したものになる。認証器データには、相手先の識別子（RP ID）のハッシュ、利用者の存在を示す UP、本人確認を示す UV が入る。
- 相手先（Relying Party）が応答を検証する手順は、[応答の検証](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion)にある。
- ES256 の署名は [DER 形式](https://www.w3.org/TR/webauthn-3/#sctn-signature-attestation-types)で表される。Web Crypto が受け取るのは固定長形式である。

## Windows のネイティブ WebAuthn API

- [WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthnisuserverifyingplatformauthenticatoravailable) は、本人確認に対応するプラットフォーム認証器の利用可否を返す。
- ネイティブ API では、[クライアントデータ](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_client_data)を呼び出し側が渡す。対話アプリから受け取った origin が署名の対象でも、そのアプリが信頼できるブラウザーだとは分からない。本人確認を必須にするよう依頼したという自己申告も、署名された UV の代わりにはならない。
