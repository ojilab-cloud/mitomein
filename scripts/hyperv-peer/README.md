# Hyper-V Socket の接続元 VM を確認するローカル試作

[実行環境の認証設計](../../docs/requirements/authentication-freshness/index.html)に関連する #98 の、Windows 11 Pro ホストと Linux VM の通信相手を確認する試作です。製品の CLI、Broker、認証セッションには接続しません。既定モードはホストの鍵や署名を扱いません。[任意選択の署名観測](../../docs/contracts/hyperv-peer/index.html#signed-observation-trial)では使い捨て鍵を一時固定して #130 の検証器に接続します。どちらも物理 TPM による保護の第三者確認、UV、VM 内のプロセスは検証しません。

運用鍵の公開鍵と属性を読む準備は、試験から分離した[Windows ホスト鍵の登録準備](../../docs/contracts/hyperv-peer/host-key.html)にまとめています。固定サービス主体、実鍵不要の候補 ACL 検査、配備・生成前の承認条件は[初回セットアップ条件](../../docs/operations/hyperv-peer/index.html#setup-stages)を参照してください。試験用クラスは運用鍵を開かず、登録準備用 inspector も署名しません。

[利用時サービス](service-binding/README.md)は、新しい接続の相手が登録済み VM であることを確認します。同じ接続で署名前後にそれぞれ新しい乱数を送り、両方の応答を確認した場合だけ証言を返します。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 成功条件と通信範囲：[接続元確認の一回の通信と成功条件](../../docs/contracts/hyperv-peer/index.html#peer-probe-exchange)
- Microsoft 公式仕様：[外部仕様の出典](../../docs/knowledge/hyperv-peer.md#hyper-v-socket-と接続元アドレス)
- 必要環境と権限：[接続元確認の必要環境と権限](../../docs/development/hyperv-peer/index.html#environment)
- 本人が Windows で実行する手順：[接続元確認を本人が Windows で実行する手順](../../docs/operations/hyperv-peer/index.html#peer-probe-run)
- 実行期限と復旧：[接続元確認の実行期限と復旧](../../docs/operations/hyperv-peer/index.html#peer-probe-recovery)
- 失敗の切り分けと保証の限界：[接続元確認の失敗の切り分け](../../docs/verification/hyperv-peer/index.html#peer-probe-triage)
- 試験用の署名観測：[試験用の署名観測](../../docs/contracts/hyperv-peer/index.html#signed-observation-trial)
- コンパイルだけの安全な確認：[通信なしで実行できる確認](../../docs/development/hyperv-peer/index.html#no-communication-checks)
- 別途許可後の一回の確認：[試験用の署名観測](../../docs/contracts/hyperv-peer/index.html#signed-observation-trial)
- 登録 PoP との合成ローカル結合：[登録 PoP との合成ローカル結合の検査](../../docs/verification/hyperv-peer/index.html#guest-link-check)
- 別途承認を要する結合専用の一回送信：[結合専用の一回送信](../../docs/contracts/hyperv-peer/index.html#guest-link-once)
- 50099 の実機結合結果（実施済み・再試行禁止）：[観測記録](../../docs/evidence/hyperv-peer/peer-probe.md#port-50099-の登録-pop-との結合)
- この変更で実行できる検査：[通信なしで実行できる確認](../../docs/development/hyperv-peer/index.html#no-communication-checks)
- 署名付き実通信の結果：[観測記録](../../docs/evidence/hyperv-peer/peer-probe.md#port-50098-の署名付き実通信)
