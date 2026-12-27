# CLI の Policy・Permission Set 操作

[MVP](README.md) · [CLI](cli.md) · [名前付きセッション](cli-session.md)

CLI は、独立した Delegation Policy と不変の Permission Set を参照し、作成・取り消しの提案を Console に送ります。Workload セッションから委譲を確定する経路はありません。本人が Console で提案を明示的に受け入れるまで、権限は変わりません。

## コマンドと共通入力

すべての操作で `--config <path>` と `--session <name>` を明示します。既存の名前付きセッションの束縛、期限、保存領域の保護を使い、要求を保存済みの鍵で署名します。自動ログインは行いません。Provider のクエリーパラメーターや `--provider` は使いません。

| コマンド | 位置引数 | 結果 |
| --- | --- | --- |
| `mitomein permission-set list` | なし | Permission Set を JSON 配列で出力する |
| `mitomein permission-set show` | ID | 一つの集合を JSON で出力する |
| `mitomein permission-set create` | 新規名 | 集合の作成を提案する |
| `mitomein permission-set clone` | 元の ID、新規名 | 元の権限と説明を保持する新規集合を提案する |
| `mitomein permission-set delete` | ID | 集合の退役を提案する |
| `mitomein policy list` | なし | Policy を JSON 配列で出力する |
| `mitomein policy show` | ID | 一つの Policy を JSON で出力する |
| `mitomein policy create` | 新規名 | Policy の作成を提案する |
| `mitomein policy clone` | 元の ID、新規名 | 名前以外の設定を保持する新規 Policy を提案する |
| `mitomein policy revoke` | ID | Policy の不可逆な取り消しを提案する |
| `mitomein permissions list` | なし | GitHub の権限カタログを JSON 配列で出力する |

名前は前後の空白を取り除いた 1〜100 文字で、制御文字を含めません。作成時の `--description` は任意で、既定値は空文字列、上限は 500 文字です。説明にも制御文字を含めません。参照・複製・退役・取り消しは名前でなく Broker が発行した 43 文字の ID を指定します。

旧 `preset` と `update` は受け付けません。Policy と Permission Set に版や置き換えはなく、複製は別 ID の作成です。既存の Policy が参照する集合を複製しても、その参照先は変わりません。

## Permission Set の作成

`--permission <resource=operation>` を権限ごとに繰り返します。Resource と Operation は GitHub 固有の識別文字列です。CLI は各権限に `provider: github` を付け、指定した組をそのまま送ります。権限は 1〜256 個で、重複した Resource と Operation の組は拒否します。metadata の追加やレベルの統合は行いません。

集合は権限の純粋な集合であり、条件や Rule を持ちません。Repository、Repositories、Organization の Resource を混在できます。対応する操作と実際の委譲可能範囲は Broker が検証します。権限カタログは選択の補助であり、委譲の根拠ではありません。対象選択には既存の GitHub installations API を使います。

退役は集合の変更や空集合への更新ではありません。有効期限内で取り消されていない Policy が参照する集合は退役できず、Broker が競合として拒否します。

## Policy の作成とセッション条件

Policy は一つの Condition、一つの Permission Set、一つの Rule を持ちます。作成時には `--permission-set <id>`、`--rule Permit` または `--rule ApprovalRequest`、次のいずれか一つの条件を必須とします。

- `--cli` は、この本人の認証済み CLI Workload セッション全体を対象にします。
- `--cli-session <id>` は、本人の現在有効な Workload Session ID 一つを対象にします。ラベルやローカルの保存名では指定しません。
- `--cli-session self` は、このコマンドが使う保存記録の実際の Workload Session ID に解決します。同じ保存名で再ログインしても新しいセッションには適用されません。

`--expires-at <Unix 秒>` を省略すると Policy 自体の期限は `null` です。これは Workload セッションや Grant の期限を延長しません。`--max-grant-duration <秒>` は 1〜3600、既定値は 600 です。複製でも条件と期限を保持し、期限切れの設定や無効な対象セッションは再検証で拒否します。

`Permit` は一致する具体的な権限を個別承認なしで委譲します。`ApprovalRequest` は一致する具体的な申請に本人の判断を求めます。複数の Policy は加算的に適用し、同じ権限では Permit を優先します。明示的な Deny Rule はなく、一致がなければ未委譲です。Provider が個別承認を必須とする操作を含む Permit Policy は、Broker が全体を拒否します。本人の権限、installation、セッションによる上限は変わりません。

## 提案と Console での受け入れ

一覧・詳細・提案の前提取得は署名付き `GET /v1/delegation` を使います。権限カタログだけは独立した `GET /v1/permissions` を使うため、カタログ取得の失敗だけで委譲一覧の取得を止めません。

作成・複製・退役・取り消しは、署名付き `POST /v1/delegation` に Change を一回だけ送ります。Broker の 202 応答には提案 ID が含まれます。CLI は標準出力に pending と ID の JSON、標準エラーに Console での受け入れ待ちを表示します。終了コード 0 は提案の受け付けであり、権限の変更を意味しません。

提案は 15 分で失効します。本人が Console で提案 ID を指定して受け入れると、Broker は元の Workload セッションの有効性と入力を再検証し、一回だけ適用します。CLI による直接適用や提案の自動承認はありません。

競合、拒否、503、応答喪失のいずれでも自動再送しません。失敗後は Console で提案の有無と現在の設定を確認してから、本人が次の操作を判断します。管理コマンドは Grant や外部サービスの認証情報を取得しません。

## 失敗と検証範囲

終了コードは、引数・設定・保存領域の不正が 2、ローカル期限切れや Broker によるセッション拒否が 3、参照・提案の失敗が 4 です。セッション拒否時は読み出した保存内容と同じ場合だけ削除し、並行した新しいログインの記録は消しません。Broker の本文や署名ヘッダーを診断に出しません。

Rust の偽 Transport 検査は、旧コマンドの拒否、集合の正確な複製、self の ID 解決、無効な集合・セッションの拒否、参照経路の独立、202 と適用済み応答の区別、競合・503 時の再送禁止を対象にします。実 Broker・Console による受け入れ、提案の失効、本番署名検証と実サービスは統合側の検証対象です。
