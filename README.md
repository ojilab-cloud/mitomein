# Mitomein

Mitomein（認印）は、利用者（Human）が自分の権限の一部を AI エージェントなどの Workload に委譲し、作業を任せるためのシステムです。Workload が自律的に判断しても、結果の最終責任は利用者が負います。**[1 インスタンスにつき利用者は 1 人](docs/requirements/system/index.html#single-human-instance)** です。別の人が使う場合は、その人専用のインスタンスをデプロイします。

**Workload が委譲を通じて行使できる権限の上限は、本人が現に持つすべての権限の総和です。** Workload が使えるのは、そのうち本人が委譲を認めた範囲だけです。

開発環境の一部が侵害されたときに、他のプロジェクトや本番環境への波及を抑えます。設計の軸は次の三つです。

> すべての権限行使には、有効な権限委譲の根拠が存在し、その根拠を権限を有する主体の意思決定まで遡ることができる。
>
> 委譲を通じた権限昇格（Privilege Escalation）を許さない。委譲先が得る権限は、委譲元が委譲できる範囲と、今回の承認範囲の両方に収まる。
>
> 侵害時の影響範囲を限定する（Blast Radius Reduction）。一つのワークロードが侵害されても、行使できる権限を作業に必要な対象・操作・期間に絞り、他の業務や利用者への波及を抑える。

## Delegation Authority と Mitomein

Mitomein は、委譲を証明する主体として Delegation Authority（DA）を定義します。DA は Web PKI の認証局（CA）に着想を得た独自の概念であり、既存の一般規格ではありません。Mitomein は、DA のリファレンス実装と、委譲を管理・利用する環境を目指します。

DA は、誰が誰に何をどの条件で委譲したかを、署名付きの Delegation Assertion で証明します。委譲元がその権限を実際に持つか、いま行使できるかは証明しません。保有権限や行使の可否は、サービスを提供する Resource Provider（RPrv）などの検証側が確かめます。理想は、RPrv が Assertion を検証して短命な認証情報を直接払い出す形です。Assertion に対応していない RPrv は、Broker や Proxy で補います。

この構成は製品に未導入です。現行 MVP は Broker が Assertion を介さずに GitHub のトークンを取得して渡す方式であり、これを最終形とはしません。詳しくは[目指すモデル](docs/requirements/system/index.html#delegation-authority-model)と[責務の分担](docs/architecture/system/index.html#delegation-responsibilities)を参照してください。

[DA の仕様](docs/contracts/delegation/authority.html#delegation-issuance)では、一つの権限について成立した委譲を、一つの提示先に向けた署名付きの証明にします。委譲先は同じ証明を期限内に何度でも使えますが、提示のたびに鍵の所持を証明します。[検証の範囲](docs/verification/delegation/index.html#da-model-verification)と、[現行 MVP から変更する承認・撤回の扱い](docs/requirements/policy-extensions/index.html#migration-open-decisions)を分けて記載しています。この方式はまだ製品には導入していません。

## なぜ権限委譲を管理するのか

開発者は複数のプロジェクトにアクセスできても、いま起動したツールが必要とするのは、そのうち一つのリポジトリの読み取りだけかもしれません。長命な認証情報を作業間で共有していると、依存パッケージの侵害や AI エージェントの誤動作が他のプロジェクトにまで及ぶおそれがあります。

認証情報が漏れていなくても、正規のツールが意図しない操作を行うことがあります。そこで、開発者が持つ権限、作業に必要な権限、実際にワークロードが使える権限を区別します。

現行 MVP の設計では、ワークロードが目的、対象、必要な権限を申請します。申請を受け付ける Broker は、その権限を委譲できる主体が何を認めたかを確認し、申請ごとに委譲の根拠と範囲を記録します。その範囲で使える短命な認証情報を、指定された受領者に渡します。

## 誰が何を承認するか

本人は、自分が委譲できる範囲内で、一つの条件、一つの Permission Set、一つの Rule を組み合わせた委譲ポリシー（Delegation Policy）を作成します。Console での作成を最終承認とし、CLI からは本人が受理するまで提案にとどめます。Policy と Permission Set は不変で、版や独立した Policy Approval オブジェクトはありません。

Broker は条件に一致する Policy の権限を具体的な対象と操作ごとに合算します。Rule は Permit と ApprovalRequest だけで、同じ権限には Permit が優先します。一致しない権限は委譲されていません。現在の GitHub アダプターは、Provider 必須承認を維持し、申請全体に Permit、RequireApproval、Deny のいずれかを返します。承認者が一件の申請に対して行う **個別承認（Request Approval）** は、その申請にだけ効力を持ちます。

委譲の判断が妥当だったかを検討し、必要に応じて見直すのは人です。Mitomein は現在有効な決定に従い、発行した認証情報から当時の判断とその根拠をたどれるようにします。外部サービス上の個々の操作と認証情報を結び付けられるかは、利用先が提供する監査情報に依存します。

## 最初の目標

MVP の対象は GitHub CLI を使う開発作業です。現在は[開発の土台](docs/development/workspace/index.html)があり、Console から Broker の疎通を確認できます。以下の認証・委譲・発行の流れは MVP の完成時に目指す動作です。

開発者は Google Workspace で Mitomein CLI にログインします。本人が事前に承認した範囲では、コードの参照や通常の Push、Pull Request の作成・マージ、既存の GitHub Actions Workflow の実行を、個別承認を待たずに進められます。

Workflow ファイルの変更やリポジトリ・組織の管理は、ログインした本人が Console で一件ずつ判断します。許可された範囲を超える申請は拒否します。

Broker は GitHub App を通じて、申請ごとに対象と権限を限定したトークンを取得します。CLI は対象のプロセスにトークンを渡し、コマンドの終了を検知したら失効を要求します。

## 開発を始める

[開発手順](CONTRIBUTING.md)に、ツールの準備と、CI と同じ共通検査をまとめています。Mitomein に固有の起動方法と再現手順は[開発環境と再現手順](docs/development/index.html)にあります。[開発時の判断基準](AGENTS.md)から設計思想と各コンポーネントの契約を確認できます。

## ライセンス

OJILab が権利を持つコードと文書は [MIT No Attribution（MIT-0）](LICENSE) で提供します。第三者のコード、テストベクター、依存ライブラリには、それぞれのライセンスが適用されます。ルートの LICENSE や各パッケージの MIT-0 表記は、それらの条件を置き換えません。

- HTTPWG の Structured Fields テストベクターには、[同梱のライセンスと著作権表示](packages/structured-fields/test/httpwg/LICENSE.md)が適用されます。
- NIST ACVP から抽出した [Rust 用フィクスチャ](fixtures/httpsig/README.md#acvp)と [TypeScript 用フィクスチャ](packages/http-message-signatures/test/acvp/README.md)には、[NIST の通知全文](fixtures/httpsig/acvp/LICENSE.md)が適用されます。出典と抽出内容は各 README に記録しています。
- 依存ライブラリのライセンスは各配布元で確認してください。標準パッケージの移植元は `packages/` の各 README に記録しています。

## ドキュメント

[文書の索引](docs/README.md)に、分野ごとの入口と、項目の状態・適用範囲の読み方をまとめています。

- [導入背景と脅威モデル](docs/requirements/threat-model/index.html) — 開発組織が防ぎたい被害と、導入前後で比較すること
- [要件と不変条件](docs/requirements/index.html) — 権限の行使から委譲を認めた主体の意思決定まで、何を根拠にたどるか
- [MVP の範囲](docs/requirements/mvp/index.html) — GitHub の権限ごとの承認条件、セッションの有効範囲、[完了条件](docs/verification/mvp/index.html)
- [構成と責務境界](docs/architecture/index.html)と[境界を越える契約](docs/contracts/index.html) — 各コンポーネントが保証する範囲。製品未導入の契約、内部試作、将来構想は項目ごとの適用範囲で区別します
