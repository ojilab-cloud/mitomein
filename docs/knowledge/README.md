# 外部知識

[文書の索引](../README.md)

Mitomein の外にある仕様、製品、実行基盤について、設計の前提に使う事実を置く。Mitomein が何を保証するかは定めない。規範は六分野の HTML に書き、根拠として必要な箇所からここへリンクする。

## 置く内容

- 第三者の仕様や製品の挙動と、その出典。公式の文書か、自分で観測した結果かを区別する。
- 確認した時点と対象の版。版が変われば成り立たなくなる条件。
- 確認できなかった範囲と、失敗した方法。

特定のコミットに対する検査の実行結果は [evidence](../evidence/README.md) に置く。知識から導いた要件や契約は、該当する分野の項目に書く。

## 一覧

| 対象 | 参照先 | 判断に使う場面 |
| --- | --- | --- |
| Windows 11 Pro の Hyper-V ホストと Linux ゲスト | [Windows と Hyper-V の認証に使える証拠](windows-hyper-v/README.md) | 接続元 VM の特定、稼働世代、TPM 保護鍵、Windows のログオン、専用サービスの権限を、何を証拠にどこまで確かめられるか判断する |
| Hyper-V と Windows の公開仕様 | [Hyper-V と Windows の公開仕様のメモ](hyper-v.md) | Hyper-V 登録と直接発行の試作が前提にする公開仕様を確認する |
| Windows の公開仕様（ホスト側試作） | [Hyper-V ホスト側試作が参照する Windows の公開仕様](hyperv-peer.md) | Windows ホスト側の試作を変更する前に、依存する API の仕様を確認する |
| Windows の本人確認と WebAuthn | [Windows の本人確認と WebAuthn の公開仕様](windows-hello.md) | 対話アプリが得た本人確認の結果を、サービスや Broker がどこまで検証できるか判断する |
| Workload Identity の関連仕様 | [Workload Identity の連携で参照する仕様](workload-identity.md) | 実行基盤の証明を受け入れる案を検討する |
| Workload Authorization Grant | [Workload Authorization Grant（WAG）の仕様](wag.md) | 外部の OAuth 認可サーバーとの連携を検討する |
| Delegation Policy の拡張の関連仕様 | [Delegation Policy の拡張で参照する仕様](policy-extensions.md) | 委譲証明、再委譲、利用回数の制限を検討する |
| GitHub | [GitHub の仕様と挙動](github.md) | GitHub App、トークン、Installation、Webhook に依存する契約や手順を変更する |
| GitHub App の権限 | [GitHub App の権限が及ぶ操作](permissions.md) | 権限ごとの承認方針を見直す |
| Git の credential helper | [Git の credential helper に届く情報](cli.md) | CLI の Git HTTPS 連携が申請範囲を決める方法を変更する |
| Console の配信とルーティング | [Console の配信とルーティングに関する第三者の仕様](console.md) | Console の配信方式やルーティングを変更する |
| Miniflare | [Miniflare による接続元情報の自動取得](miniflare.md) | ローカルの検査や開発サーバーが外部へ通信する条件を確認する |
| 脅威モデルの前提 | [脅威モデルが前提にする外部の事実](threat-model.md) | 脅威シナリオの前提が今も成り立つかを確認する |
