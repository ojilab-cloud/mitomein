# 観測記録

[文書の索引](../README.md)

特定の版と環境で検査や試験を実行した結果を置く。記録はその時点の実装に対する履歴であり、現在の実装や別の環境の証拠にはならない。仕様は六分野の HTML が定め、記録は仕様を変えない。

## 記録に含めること

- 対象のコミットまたは版、実行した日付、実行環境。
- 実行した検査と結果。ローカルの合成環境と実環境を区別する。
- 未確認の範囲。確認できなかった理由が分かる場合はその理由。
- 判定基準を定める[検証](../verification/index.html)の項目へのリンク。

秘密、トークン本体、個人を特定する値は記録しない。仕様や委譲モデルを改訂したら、旧モデルに対する成功結果を新しいモデルの証拠に流用しない。記録と採用済みの仕様が食い違う場合の扱いは、[仕様と実際の挙動の区別](../README.md#仕様と実際の挙動を区別する)に従う。

第三者の仕様や製品そのものの挙動は [knowledge](../knowledge/README.md) に置く。

## 一覧

記録は話題ごとのディレクトリに置く。話題名は六分野と同じものを使う。

| 話題 | 参照先 | 記録の対象 |
| --- | --- | --- |
| workspace | [Broker 入口の合成と Credential 経路](workspace/2026-12-13-broker-composition.md) | オフライン検査（2026-12-13） |
| workspace | [Broker と Console のローカル統合](workspace/2026-12-13-broker-console-integration.md) | ローカル統合検査（2026-12-13） |
| workspace | [CLI と workerd の統合](workspace/2026-12-13-cli-workerd.md) | 統合検査（2026-12-13） |
| workspace | [Console の配信ヘッダー](workspace/2026-12-13-console-headers.md) | 成果物、開発サーバー、ローカルプレビューの検査（2026-12-13） |
| workspace | [ローカル workerd での HTTP 署名](workspace/2026-12-13-httpsig-workerd.md) | HTTP 署名の検査（2026-12-13） |
| workspace | [Broker の署名付きセッション経路](workspace/2026-12-13-signed-session-route.md) | セッション経路の検査（2026-12-13） |
| workspace | [Console からの CLI セッション個別失効](workspace/2026-12-28-console-cli-session-revocation.md) | 個別失効の検査（2026-12-28） |
| workspace | [Miniflare の接続元情報取得を無効にした後の観測](workspace/2026-12-29-miniflare-cf-fetch.md) | 無効化後の観測（2026-12-29） |
| workspace | [CLI Session の同一性と委譲非継承](workspace/cli-session-identity.md) | 別セッションへの非継承の検査 |
| workspace | [認証用の標準パッケージの移植](workspace/standard-packages-port.md) | 移植した時点の検査 |
| cli | [実バイナリによるローカル HTTPS E2E](cli/2026-12-14-https-e2e.md) | 合成サービスに対する E2E（2026-12-14） |
| cli | [名前付きセッションのローカル HTTPS E2E](cli/2026-12-14-named-session-e2e.md) | 名前付きセッションの E2E（2026-12-14） |
| console | [Console のブラウザ検証記録](console/browser-verification.md) | ブラウザでの画面操作の検証 |
| console | [配信方式とルーティング方式の比較](console/routing.md) | ローカルの Worker とブラウザでの比較 |
| deploy | [Phase 3 の発行・検証経路の有効化](deploy/2027-01-02-phase3.md) | 本番設定の前後での未認証要求の扱い（2027-01-02） |
| deploy | [デプロイ手順のオフライン確認](deploy/2026-12-13-runbook-offline.md) | 手順のオフライン確認（2026-12-13） |
| deploy | [Secrets Store 移行のオフライン確認](deploy/2026-12-19-secrets-store.md) | 移行のオフライン確認（2026-12-19） |
| deploy | [github-org モードのローカル検査](deploy/2026-12-20-github-org-mode.md) | 配布モードのローカル検査（2026-12-20） |
| github | [CLI の委譲から GitHub での行使まで](github/2027-01-03-delegation.md) | Phase 3・4A の本番操作とローカル検査（2027-01-02〜03） |
| github | [組織連携と Members 読み取り権限の本番報告](github/members-read.md) | 本番環境での報告 |
| hyperv | [Windows ホストと Linux ゲストの認証に関する調査記録](hyperv/host-guest-authentication.md) | 調査の記録 |
| hyperv | [Hyper-V 登録のローカル結合検査](hyperv/local-integration.md) | ローカル結合検査 |
| hyperv-peer | [接続元 VM 確認試作の実機記録](hyperv-peer/peer-probe.md) | Hyper-V Socket の接続元確認 |
| hyperv-peer | [登録フレーム実機試験の記録](hyperv-peer/frame-trial.md) | 登録フレームの実機試験 |
| hyperv-peer | [登録用ホストサービス試作の検査記録](hyperv-peer/host-service.md) | ホストサービス試作の検査 |
| hyperv-peer | [専用サービスの一回限りの試験の記録](hyperv-peer/service-trial.md) | 専用サービスの試験 |
| hyperv-peer | [通常 UV のログオン束縛試作の記録](hyperv-peer/user-verification.md) | UV とログオンの束縛 |
| hyperv-peer | [Windows のログオン、本人確認、管理情報の観測記録](hyperv-peer/logon.md) | ログオンと管理情報の観測 |
| hyperv-peer | [試験鍵の所有者エラーの事後調査](hyperv-peer/key-owner.md) | Windows のイベント記録と後日の昇格セッションの照会 |
| hyperv-peer | [未完成の PCP 鍵へのアクセス制御設定の観測記録](hyperv-peer/pre-finalize.md) | PCP 鍵のアクセス制御の観測 |
