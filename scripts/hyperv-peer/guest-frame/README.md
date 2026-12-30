# ゲスト登録専用フレームの Linux 側送受信（未接続の試作）

[フレーム仕様 v1 とホスト側](../service-transport/README.md) · [登録専用観測の payload](../service-wire/README.md) · [登録専用 PoP](../../../docs/contracts/hyperv/guest-registration-pop.html)

Issue #98 のゲスト側のうち、CLI が作った登録専用 PoP を親ホストへ1回送り、署名付き観測を1件受け取る部分です。[guest_registration.py](guest_registration.py) は Python 3 の標準ライブラリだけを使います。製品の CLI には組み込んでいません。

Python を選んだ理由は依存と安全性の制約です。リポジトリは Rust の `unsafe` を禁止しており、標準ライブラリと現在の依存構成には `AF_VSOCK` を安全に扱う手段がありません。製品へ組み込む場合は、依存の追加を別に判断します。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 使い方：[ゲスト側の送受信](../../../docs/contracts/hyperv-peer/registration-frame.html#guest-sender)
- 境界：[ゲスト側の送受信](../../../docs/contracts/hyperv-peer/registration-frame.html#guest-sender)
- ローカル検査：[ゲスト側フレームの結合検査](../../../docs/verification/hyperv-peer/host-service.html#guest-frame-check)
- 確認結果：[観測記録](../../../docs/evidence/hyperv-peer/host-service.md#guest-frame-の結合検査)
- 未確認の範囲：[ゲスト側フレームの結合検査](../../../docs/verification/hyperv-peer/host-service.html#guest-frame-check)
