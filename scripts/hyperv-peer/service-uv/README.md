# 通常 UV の Windows ログオンへの束縛（未接続の内部試作）

[鮮度判定の契約](../../../docs/requirements/authentication-freshness/index.html#state-change-effects) · [ログオンと本人確認の観測](../../../docs/evidence/hyperv-peer/logon.md) · [サービスのライフサイクル](../service-runtime/README.md)

[SessionUserVerification.cs](SessionUserVerification.cs) は、通常 UV を、確認したときの登録ホスト、本人、Windows ログオンに結び付けてメモリだけに保持します。サービス本体のビルドには含めず、製品側のどのコードからも生成しません。

サービスとして Windows の状態を読む部品と、本人へ確認を求める部品は interface だけです。Windows Hello の結果を、サービスが信用できる形で受け取る経路が確立していないためです。実装は合成検査と、自分のプロセスだけを扱う[結合試験](../../../docs/contracts/hyperv-peer/user-verification.html#hello-link-probe)の中にしかありません。これとは別に、対話アプリが自分自身のログオンを読む[部品](../../../docs/contracts/hyperv-peer/user-verification.html#own-logon)があります。

[UserConfirmation.cs](UserConfirmation.cs) は、指定されたコンソールのログオンで固定の確認用アプリを開始し、保持したプロセスの終了コードだけから Windows の本人確認の結果を読む独立した部品です。上の interface には接続していません。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 確認と利用：[通常 UV の確認と利用](../../../docs/contracts/hyperv-peer/user-verification.html#uv-binding)
- 変化ごとの扱い：[変化ごとの通常 UV の扱い](../../../docs/contracts/hyperv-peer/user-verification.html#uv-change-handling)
- セッション変更通知の受け口：[セッション変更通知の受け口](../../../docs/contracts/hyperv-peer/user-verification.html#session-change-receiver)
- 期限：[通常 UV の期限](../../../docs/contracts/hyperv-peer/user-verification.html#uv-deadline)
- 自分のプロセスのログオンの読み取り：[自分のプロセスのログオンの読み取り](../../../docs/contracts/hyperv-peer/user-verification.html#own-logon)
- 物理コンソールのログオンの読み取り：[物理コンソールのログオンの読み取り](../../../docs/contracts/hyperv-peer/user-verification.html#console-logon)
- Windows で試すための無人プログラム：[OwnLogonProbe の入出力](../../../docs/contracts/hyperv-peer/user-verification.html#own-logon-probe)
- 実測の記録：[観測記録](../../../docs/evidence/hyperv-peer/user-verification.md#ownlogonprobe-の実測)
- 本人の操作を伴う結合試験：[本人の操作を伴う結合試験の入出力](../../../docs/contracts/hyperv-peer/user-verification.html#hello-link-probe)
- 合成検査：[通常 UV 試作の合成検査](../../../docs/verification/hyperv-peer/user-verification.html#uv-check)
- 観測済みの事実と未確認の範囲：[通常 UV 試作の観測済みの事実と未確認の範囲](../../../docs/verification/hyperv-peer/user-verification.html#uv-unverified)
