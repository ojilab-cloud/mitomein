# 詳細設計

[全体設計](../README.md) · [導入背景と脅威モデル](../threat-model/README.md) · [MVP](../mvp/README.md) · [今後の拡張](../extensions/README.md)

権限委譲の流れを追う場合は、「主体と権限委譲」で誰が何を決めるか、「Delegation Policy」で各申請の判断方法、「Credential の管理」で委譲と発行の効力を確認できます。

## 委譲の成立と効力

| 文書 | 確認できること |
| --- | --- |
| [コンポーネント間の契約](contracts.md) | 短命な証明で状態をどこまで減らせるか。各境界で何を確認し、中断や競合に対して何を保証するか |
| [主体と権限委譲](delegation.md) | 誰が委譲を認め、その判断の根拠をどこまでたどるか。権限昇格をどう防ぎ、侵害時の影響範囲をどう限定するか |
| [Delegation Authority と委譲証明](delegation-authority.md) | 製品未導入の DA 経路の用語と責務、親子の再委譲、撤回、委譲証明 v1、鍵の更新・停止、一回交換と失敗時の再要求 |
| [Delegation Policy](delegation-policy.md) | 一つの Condition × 一つの集合 × 一つの Rule、不変な Policy の加算的評価、取り消し、#80 の履歴独立性 |
| [Credential の管理](credentials.md) | 申請・Grant・発行済み Credential の期限、GitHub の初期接続で受け入れる有効期間、発行と失効の追跡 |
| [Broker の保存と原子操作](storage.md) | D1 の条件付き更新とトリガーで競合を制御する範囲、呼び出し元に残る検証 |

## 申請者と承認者の確認

| 文書 | 確認できること |
| --- | --- |
| [Workload の認証](workload.md) | 識別と鍵の保証範囲、セッションの作成・継続・再認証・失効、別セッションへの委譲の非継承 |
| [Human の認証と承認](human.md) | OIDC の認証結果をどう扱い、Console で何を確認して承認するか |

## Console

| 文書 | 確認できること |
| --- | --- |
| [Console の設計方針と技術選定](console.md) | Web Standards First、Internationalization by Design、Accessibility by Default、SolidJS と Lit の責務 |
| [Console のルーティング](console-routing.md) | URL と画面の対応、配信と認証の制約、実装方式の比較と未検証事項 |
| [Console の発行・判断履歴](console-audit.md) | 当時の Policy・集合・個別承認と発行結果の参照、本人限定の API、未保存の権限証拠の区別 |

## 暗号と実行基盤

| 文書 | 確認できること |
| --- | --- |
| [暗号方式と鍵の管理](cryptography.md) | 接続先ごとにどの鍵を信頼し、署名方式をどう選び、移行するか |
| [技術選定と依存管理](platform.md) | 各コンポーネントの実行基盤、標準規格の実装を共有する範囲、ビルドとデプロイの権限をどう分けるか |
