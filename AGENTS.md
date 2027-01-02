# Mitomein の開発指針

## 作業の入口

1. [概要](README.md)、[全体の要件](docs/requirements/system/index.html)、[全体の構成](docs/architecture/system/index.html)で、どの Human が何を決め、どの Workload が権限を使うかを確認する。
2. [設計思想](docs/philosophy/README.md)のうち、[人と AI の分担](docs/philosophy/approach/human-steers-ai-implements.md)と[不変条件](docs/philosophy/system-design/requirements-and-invariants.md)を起点に、作業に関係する原則を読む。
3. [文書の索引](docs/README.md)で分野を選び、分野の `index.html` から作業に関係する話題の詳細へ進む。影響する[契約](docs/contracts/index.html)と[検証](docs/verification/index.html)の参照先もたどる。着手前に [MVP の完了条件](docs/verification/mvp/index.html)のどの振る舞いを検証するか決める。

設計の相談では、仕様の説明や未決事項の整理も含めて [design-discussion](.agents/skills/design-discussion/SKILL.md) を使う。人間が選択肢を選んだことを、その選択肢に共通する前提への合意と取り違えない。

## 文書を読み書きする前に

- 項目の `data-status` は採用状況、最初の段落の適用範囲は製品のどの段階に当てはまるかを示す。どちらも実装の有無や検査の結果を示さない。読み方は[項目の状態](docs/README.md#項目の状態)と[項目の適用範囲](docs/README.md#項目の適用範囲)に従う。
- 採用済みの項目を横断して探すときは `mise run accepted` を使う。一覧にないことを、制約がない根拠にしない。HTML の作成指示は執筆に使い、要件として扱わない。
- 文書を増やす前に、[詳細を分ける基準](docs/README.md#詳細を分ける基準)に沿って、既存の項目への追記で足りるか判断する。同じ事実を複数の分野に書かず、定義へリンクする。
- 未決の判断を埋めるために仕様を作らない。検査の成功や実装の完了だけで採用済みにしない。記録がない承認を書かない。
- `docs/` 以下は常体で書き、例示用のコードや実装例を載せない。第三者の仕様や製品の挙動は [knowledge](docs/knowledge/README.md)、特定の版と環境での実行結果は [evidence](docs/evidence/README.md) に分ける。

## 判断の範囲

- 委譲の妥当性は Human が判断する。Broker は現在有効な根拠を評価し、監査記録から新たな許可や取り消しを推定しない。
- 権限の上限、承認条件、信頼の起点、秘密の受領者、失効保証を変える判断は Human に委ねる。未決の判断が必要な箇所は切り分け、独立した検証を進める。
- [状態の最小化と短命な証明](docs/architecture/system/index.html#state-minimization)に従う。状態を追加する前に、保存せずに満たせない不変条件と、保持する主体・期間を明らかにする。
- 実装者は契約と不変条件を満たす内部構造を選ぶ。現行 MVP と、製品未導入の契約、内部試作、将来構想を[適用範囲](docs/README.md#項目の適用範囲)で分ける。
- [技術選定](docs/architecture/platform/index.html)に従う。TypeScript は pnpm、CLI は Cargo、Cloudflare は cf CLI を使う。Console は [Web Standards First の 8 原則](docs/architecture/console/index.html#web-standards-first)に従う。標準 HTML、CSS、標準 Web API を優先し、状態と表示の依存が複雑な箇所に SolidJS を使う。再利用や独立性のために Web Components が必要な場合は Lit を使い、公開契約を Web 標準で定義する。PWA は Console の提供形態として扱い、コンポーネント名には使わない。
- Console では [Internationalization by Design](docs/requirements/console/index.html#internationalization-by-design) に従い、表示文言をロジックから分け、言語・タイムゾーン・通貨を独立して扱う。
- [Accessibility by Default](docs/requirements/console/index.html#accessibility-by-default) に従い、WCAG 2.2 Level AA を品質目標とする。

## Windows 実機の調査

`scripts/hyperv-peer/` や Host 担当者に渡す調査用スクリプトでは、未知の挙動を調べるための診断結果をテストの期待値にしない。想定した失敗を模擬して同じ分類が返ると確かめても、実機で何が起きたかは分からない。観測項目や値を仮説に合わせて絞らず、秘密情報を除いた実測値と未確認事項を残す。診断結果の確認と、鍵の保護・誤削除防止など既に定めた安全条件の検証は分ける。

## 完了の根拠

- 過去の挙動を固定するだけのテストは追加せず、既存のものも削除する。リリースのたびに変更と無関係な本番操作を繰り返さない。現行の要求と不変条件から検証対象を選ぶ。
- テストの追加・維持を判断する前に[テストで得る保証と復旧時間](docs/verification/testing/index.html#test-value-and-recovery-time)を読む。型や処理の流れ、既存の検証では防げない不具合と、CI の待ち時間が復旧に与える影響を比較する。
- [開発手順](CONTRIBUTING.md)に沿って `mise run check` を実行する。変更に関係する拒否・競合・失敗時の振る舞いも確認する。
- 実環境での確認が必要な項目には、実行環境、対象コミット、結果、未確認の範囲を [evidence](docs/evidence/README.md) に残す。秘密やトークン本体は記録しない。
- 設計が変わったら、変更した事実の定義元と、それを案内する上位の文書を同じ変更で更新する。
