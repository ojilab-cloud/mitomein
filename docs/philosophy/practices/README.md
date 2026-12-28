# 実装とデータ運用の規律（Practices）

本ディレクトリでは、システム設計原則を実装作業およびデータモデル策定に適用する際の**実装規律および運用評価基準**を定義する。

## 規律一覧

* [設計としての型システム (Types as Design)](types-as-design.md)  
  型システムをアノテーションではなく設計の表現媒体とし、設計に反するコードをコンパイルエラーとして機械的に排除する。
* [デフォルトでの不変性 (Immutability by Default)](immutability-by-default.md)  
  データはデフォルトで不変（Immutable）とし、状態変更は新値への変換として表現する。
  可変性は厳格な例外として局所化する。
* [内部実装ではなく振る舞いを検証する (Test Behavior, Not Implementation)](test-behavior-not-implementation.md)  
  実行によって得る保証と CI の待ち時間が復旧に与える影響を比較し、振る舞いを変えない実装変更では壊れないテストを必要最小限だけ残す。
* [コメントは「Why」を記録する (Comments Explain Why)](comments-explain-why.md)  
  コードや型から復元できない外部制約、採用を見送った代替案、トレードオフの根拠（Why）のみをコメントに記録する。
