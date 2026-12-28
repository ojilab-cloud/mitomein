# Mitomein の開発指針

## 作業の入口

1. [概要](README.md)と[全体設計](docs/README.md)で、どの Human が何を決め、どの Workload が権限を使うかを確認する。
2. [設計思想](docs/philosophy/README.md)のうち、[人と AI の分担](docs/philosophy/approach/human-steers-ai-implements.md)と[不変条件](docs/philosophy/system-design/requirements-and-invariants.md)を起点に、作業に関係する原則を読む。
3. [MVP](docs/mvp/README.md)と[契約](docs/design/contracts.md)から該当する詳細設計に進む。着手前に[完了条件](docs/mvp/acceptance.md)のどの振る舞いを検証するか決める。

## 判断の範囲

- 委譲の妥当性は Human が判断する。Broker は現在有効な根拠を評価し、監査記録から新たな許可や取り消しを推定しない。
- 権限の上限、承認条件、信頼の起点、秘密の受領者、失効保証を変える判断は Human に委ねる。未決の判断が必要な箇所は切り分け、独立した検証を進める。
- [状態の最小化と短命な証明](docs/design/contracts.md#状態の最小化と短命な証明)に従う。状態を追加する前に、保存せずに満たせない不変条件と、保持する主体・期間を明らかにする。
- 実装者は契約と不変条件を満たす内部構造を選ぶ。MVP と[将来の拡張](docs/extensions/README.md)を分ける。
- [技術選定](docs/design/platform.md)に従う。TypeScript は pnpm、CLI は Cargo、Cloudflare は cf CLI を使う。Console は [Web Standards First の8原則](docs/design/console.md)に従う。標準 HTML、CSS、標準 Web API を優先し、状態と表示の依存が複雑な箇所に SolidJS を使う。再利用や独立性のために Web Components が必要な場合は Lit を使い、公開契約を Web 標準で定義する。PWA は Console の提供形態として扱い、コンポーネント名には使わない。

- Console では [Internationalization by Design](docs/design/console.md#internationalization-by-design) に従い、表示文言をロジックから分け、言語・タイムゾーン・通貨を独立して扱う。
- [Accessibility by Default](docs/design/console.md#accessibility-by-default) に従い、WCAG 2.2 Level AA を品質目標とする。

## 完了の根拠

- テストの追加・維持を判断する前に[テストで得る保証と復旧時間](docs/mvp/engineering.md#テストで得る保証と復旧時間)を読む。型や処理の流れ、既存の検証では防げない不具合と、CI の待ち時間が復旧に与える影響を比較する。
- [開発環境と検証](docs/mvp/engineering.md)に沿って `pnpm run check` を実行する。変更に関係する拒否・競合・失敗時の振る舞いも確認する。
- 実環境での確認が必要な項目には、実行環境、対象コミット、結果、未確認の範囲を残す。秘密やトークン本体は記録しない。
- 設計が変わったら該当する文書と索引を更新する。文書は Mermaid を除いて各 200 行以内とし、サンプルコードや実装例を載せない。
