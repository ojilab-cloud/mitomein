# MVP の範囲

[プロジェクト概要](../../README.md) · [全体設計](../README.md) · [今後の拡張](../extensions/README.md)

MVP の目標は、開発端末に長命な GitHub 認証情報を置かずに、日常の開発を事前承認で進め、Workflow を編集するときや管理作業に入るときは本人が判断できることです。GitHub CLI での一連の作業に複数の申請があれば、Broker は一件ずつ Delegation Policy を評価します。

## 目次

| 文書 | 確認できること |
| --- | --- |
| [開発環境と検証](engineering.md) | 現在動く範囲、依存とビルドの検査、実環境での検証に進む条件 |
| [本番設定とデプロイ手順](deploy.md) | D1 と設定の準備、公開経路と cron、反映・確認・復旧の手順、オフラインで確認した範囲 |
| [GitHub Release とビルド来歴](release.md) | 固定 builder の署名分離、成果物と来歴の公開、GitHub 公式の検証手段 |
| [環境に依存しない配布アーカイブ](release-bundle.md) | release.tar の生成契約、収録対象と上限、再ビルドしない反映とオフライン検査 |
| [GitHub 組織連携だけの配布](deploy-github-org.md) | CLI・申請・発行を有効にせず、組織連携、Webhook、Queue 同期を配布・確認する手順 |
| [CLI の Permission Set 操作](cli-presets.md) | 権限、Permission Set、Policy の照会、変更の提案、Console での確定 |
| [CLI の内部 API](cli.md) | ローカル実行、Broker プロトコル、再試行とオフライン検査の範囲 |
| [名前付きセッションと再利用](cli-session.md) | `mitomein login`・`run --session`・`logout` の仕様、`login --session-ttl` による初期選択と本人の承認、保存先の保護、束縛と期限、一回完結との違い |
| [Broker の管理 API](../../apps/broker/admin-contract.md) | 不変な集合と Policy の作成、提案受理、不可逆な廃止・取り消し |
| [Delegation Policy](../design/delegation-policy.md) | Condition × Permission Set × Rule、加算的な評価、個別承認と失効 |
| [権限ごとの承認方針](permissions.md) | Workflow の実行と編集をどう区別するか。管理権限を委譲するときにどの影響を確認するか |
| [Permission Set](permission-sets.md) | 対象と操作からなる不変の集合、Policy 間の共有、参照中の廃止拒否 |
| [GitHub での委譲](github.md) | 組織全体のポリシー、本人が委譲できる範囲、GitHub App の権限、トークンの引き渡しと失効の限界 |
| [Git HTTPS と gh](cli-github.md) | シェル単位で名前付きセッションを使い、操作ごとに一つのリポジトリに権限を限定する方法 |
| [GitHub App の登録と接続確認](github-app-registration.md) | ブラウザの入力値、最小権限、本人・組織の OAuth 連携とセッションによる解除、インストールと接続試験 |
| [開発ツールによる GitHub App の登録](github-app-manifest.md) | manifest の読み取り構成、SSH 転送、保存先に依存しない stdout JSON、インストール URL と App JWT による接続確認、復旧とオフライン検査 |
| [GitHub App 定義の差分・適用・承認確認](../../tools/github-app/README.md#定義の差分適用承認確認) | 宣言、App 定義、組織の承認済み権限を区別し、画面操作後に API で照合する管理ツールの範囲と制約 |
| [GitHub Webhook と Queue](github-webhook.md) | 検出用 Queue と秘密の配布、受信・再試行・欠落の回復、ローカル検査の範囲 |
| [MVP の完了条件](acceptance.md) | 同じ作業中に事前承認、個別承認、拒否、再発行、失効を検証する方法 |
| [導入効果の評価](../threat-model/evaluation.md) | 既存の認証経路、同じセッションから得られる権限、下流の処理を含めて影響範囲を比較する方法 |

## 本人の事前承認と申請ごとの評価

GitHub Organization の管理者は、GitHub App にアクセスを認めるリポジトリと権限を選びます。[インスタンスに登録した本人](../README.md#コア仕様1-インスタンスにつき-1-人の-human)は、自分が委譲できる範囲内で、不変な Permission Set と独立した Policy を作成します。Console の作成を最終承認とし、CLI からは提案だけを作れます。Policy の版、置き換え、独立した Policy Approval オブジェクトはありません。

Policy は一つの Condition × 一つの Permission Set × 一つの Rule です。条件は本人の全 CLI セッションまたは特定の有効な Workload Session ID、Rule は Permit または ApprovalRequest とします。複数の Policy を具体的な権限ごとに合算し、同じ権限では Permit が優先します。一致しない権限は未委譲です。Provider 必須承認と本人・Installation・セッションの上限は維持します。

[取り消し](../design/delegation-policy.md#変更と失効)は不可逆で、新しい Policy を作成しても古い Policy は自動的に失効しません。取り消された元の根拠に依存する既存 Grant からは、新規発行・再発行・未引き渡し分の取得もできません。

| 申請の内容 | 評価結果（Decision） | 開発者の操作 |
| --- | --- | --- |
| 対象リポジトリで事前承認されたコードの参照・通常の Push、Issue、PR、マージ、既存の Workflow の実行・再実行 | Permit | CLI から申請し、Console を開かずに作業を続ける |
| Workflow ファイルの作成・変更・削除、リポジトリ、組織、メンバー、Secrets、Webhook、Self-hosted Runner の管理 | Require Approval | CLI でログインした本人が Console で申請全体を承認または拒否する |
| 未対応、上限外、または委譲の根拠がない権限を含む申請 | Deny | 申請全体を拒否し、個別承認や一部発行で回避しない |

Broker は実効権限の全体を評価します。通常の Push と Workflow の編集をまとめて申請した場合も、申請全体に個別承認が必要です。個別承認の際、本人は[別のアクセス手段を作れる操作](../threat-model/scenarios.md#t14-privilege-persistence)も考慮し、申請全体について委譲の可否を判断します。利用先の制約で承認範囲を守れなければ発行を止めます。

## 一つの作業が終わるまで

1. 委譲者（Delegator）が CLI から Google Workspace でログインします。Broker は本人を確認し、CLI が生成した公開鍵を [Workload Session](../design/workload.md) に紐付けます。ログインだけで外部サービスの権限は発生しません。
2. Workload が目的、対象、必要な権限を申請します。CLI はセッション鍵で署名し、Broker はセッション、委譲権限、実効権限と Policy を確認します。
3. Permit なら Broker は事前承認と評価結果を根拠に Grant を作成します。Require Approval なら Console で本人の個別承認（Request Approval）を得てから Grant を作成します。Deny の場合や本人が拒否した場合は、Grant を作成しません。
4. Broker は Grant ごとに対象と権限を絞って Installation Access Token を取得します。CLI は申請元のセッションで受け取り、対象コマンドに渡します。GitHub CLI は GitHub に直接アクセスします。
5. CLI はコマンドの終了を検知したら、そのトークンの失効を要求します。次の作業に別の権限が必要なら、新たに申請します。

Permit と判定した申請について同じ範囲のトークンを再発行するときも、Broker は条件を再評価します。個別承認に基づく Grant からの発行は一回に限ります。Workflow の編集や管理操作を承認・拒否しても、開発作業に使う Grant の範囲と期限は変わりません。

CLI のログアウトやセッションの期限切れで、そのセッションからの新規発行・再発行と取得を止めます。

[GitHub が発行するトークン](github.md)の有効期間は発行から 1 時間です。早期失効に失敗した場合は、セッション終了後もトークンが使える可能性があります。発行を一回に限っても、GitHub API の呼び出し回数は制限できません。

## MVP が保証する範囲

| 領域 | 必須の振る舞い |
| --- | --- |
| Human | Google Workspace で本人を確認する。GitHub への発行には本人連携と本人が owner の組織への連携が必要 |
| Workload | 事前登録を求めず、セッションごとに一時的な Principal を作成し、署名・本文・再送を検証する |
| Broker | 申請内容を固定し、有効な Policy の加算的な和集合を評価する。承認の競合、範囲外の発行、重複発行を防ぐ |
| Console | 個別承認が必要な申請の一覧、詳細、承認、拒否、判断の履歴を提供する |
| CLI | 署名付き申請、必要な場合の承認待ち、取得、コマンド実行、終了時の失効要求を扱う |
| GitHub | 対象と権限を限定し、付随する権限、実際の期限、失効結果を伝える |
| 監査 | 各発行から、適用した Policy と具体的な権限の根拠、評価結果、必要な承認、判断時点の委譲権限と承認権限の根拠まで遡れる。秘密情報を残さずに引き渡しと失効の結果を追跡する |

MVP の Broker が管理するのは、CLI 配下の Workload に対する GitHub の権限委譲とトークンの引き渡しです。[開発環境や依存関係が侵害された場合](../threat-model/scenarios.md)の被害は、同じ環境から使える別の認証情報や、変更を受け取るジョブの権限にも左右されます。[GitHub Actions のジョブ自身が Broker に申請する仕組み](../extensions/github-actions.md)は将来の拡張です。

Web Push は任意です。目的と権限の自動照合、外部の実行基盤による身元証明、再委譲、Proxy、#60 の Delegation Assertion による委譲証明は [今後の拡張](../extensions/README.md) とします。Assertion の発行・検証は実装しません。現在の GitHub 資格情報と Broker 向けセッション認証は、それぞれの用途に固有であり、汎用の委譲証明ではありません。

## 実装を進める順序

| 段階 | 確かめること |
| --- | --- |
| 基盤 | 標準パッケージの移植、依存検査、テスト、配布経路を確立できるか |
| 暗号と認証 | Rust と Workers の署名が相互運用でき、両主体をそれぞれ認証できるか |
| 委譲 | Policy の評価と個別承認の両方で、申請、判断、Grant の対応が障害や同時実行でも崩れないか |
| GitHub 連携 | 必要な権限だけを取得し、CLI から利用と失効ができるか |
| 承認体験と検証 | 日常の開発を事前承認で続けながら、Workflow の編集や管理作業をスマートフォンで判断し、結果を追跡できるか |

## 実装前に詰める判断

[コンポーネント間の契約](../design/contracts.md)を基準に、権限の範囲、期限、信頼の起点、障害時に許す振る舞いは Human が決めます。実装者は、互換性や最小権限を実測し、その根拠を示します。確定した条件を満たすデータ配置、内部構造、テスト方法は実装者が選びます。

| 判断 | 決める必要があること |
| --- | --- |
| セッションの確立 | 登録済み本人と信頼する OP の配備先設定、および [名前付きセッション](cli-session.md#保存領域と同一-uid-からのアクセス範囲) で同じ UID のプロセス（子を含む）が保存ファイルを読める性質の受け入れ可否。ペアリングの本番入口への接続は実装済み |
| 委譲と Policy | GitHub 側の保護設定の変更を把握する方法、実環境での発行と取り消しの競合確認。Policy 作成・提案受理・取り消しの契約は確定済み |
| GitHub 連携 | 対応するコマンドと各操作に必要な最小権限、付随する権限を検証できる範囲 |
| 署名 | 必須の署名対象、時刻の許容差、再送の判定範囲（CLI と Worker 間の ML-DSA-65 相互運用はローカル検査済み） |
| 有効期間 | CLI の期間選択は初期値 6 時間、運用上限内で最大 24 時間として実装済み。Human は配備先の既定期間と上限を決め、申請・Grant の期限と終了時の処理を確認する。再認証による委譲の自動継続は未採用 |
| 状態管理 | D1 と Durable Objects の分担、CLI への結果通知、引き渡し中断時の再取得と重複防止 |
| 運用 | 鍵の交換、失効処理の担当と失敗時の扱い、監査記録の保存期間と改変対策 |

最終的な合否は [MVP の完了条件](acceptance.md) で判断します。
