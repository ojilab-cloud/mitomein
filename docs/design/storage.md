# Broker の保存と原子操作

[詳細設計](README.md) · [契約](contracts.md) · [Credential の管理](credentials.md)

## 保存の責務

MVP の保存層は D1 を唯一の事実源とします。承認、発行枠の確保、引き渡しの確定を、それぞれ一つの条件付き SQL 文で実行します。関連する挿入は SQLite のトリガー内で行うため、途中で失敗した場合は文全体がロールバックされます。Durable Objects と読み取りレプリカは使用しません。

スキーマの事実源は [番号付きマイグレーション](../../apps/broker/src/store/migrations/)です。適用する側がファイル名順の実行と適用履歴を管理します。現在は公開 HTTP 経路の設定、D1 の作成、Worker バインディング、マイグレーション実行コマンドを追加していません。

## 状態遷移と競合

| 操作 | 保存層で確かめること |
| --- | --- |
| nonce の消費 | 有効な CLI と Workload のセッション。同一セッションの nonce は主キーで一度だけ受理する |
| 申請の記録 | 元のセッションの有効性。同じ申請 ID は上書きしない。内容、ハッシュ、期限、発行上限は変更しない |
| 承認と Grant | pending、表示したハッシュ、有効期限、Decision とその根拠。個別承認は有効な Console セッションの本人に限る |
| 拒否・取り消し・期限切れ | pending からだけ確定できる。期限切れは Require Approval の Decision があり現在時刻が承認期限以上の場合に確定する。承認済み申請の取り消しには Grant または根拠の取り消しを使う |
| 発行枠の確保（claim） | Grant、委譲権限、Policy の版、Policy Approval、必要な Request Approval、元の CLI と Workload のセッション、受領者、残り回数 |
| 引き渡しの確定 | issued から一度だけ更新し、claim と同じ根拠、受領者、Provider の有効期限、失効要求と引き渡し保留がないことを再確認する |
| 根拠の取り消し | 主体と権限根拠を記録し、取り消し以後の claim と引き渡しを止める。取り消しを解除して既存の Grant を復活させない |
| CLI ログイン手続き | 開始時は未登録鍵と要求の一意性。承認時は失敗 5 回未満、設計判断に沿って `600`（10 分）を指定する設定値 `CLI_LOGIN_LIFETIME_SECONDS` に基づく期限内の pending、コードハッシュ、登録した本人の有効な Console セッション。確立時は 5 秒以上の照会間隔、本人の承認済み、未期限、鍵の未重複 |

署名付きの申請取得・取り消しと Console の詳細取得・判断では、本人の申請を読み出した後、承認期限に達した pending を条件付きで expired にして読み直します。並行しても期限切れ監査は一件だけ残ります。Console の一覧では未読の期限切れも表示します。Deny と評価失敗は期限切れに変更しません。

Decision は理由を必須とし、Deny と評価失敗は委譲権限や Policy の根拠なしでも記録できます。評価失敗は status が failed、outcome が NULL となり、明示的な Deny と区別できます。どちらからも Grant や Request Approval は作りません。

Decision の Policy 参照は JSON 配列の不変スナップショットとして保存し、同じ INSERT のトリガーで全件を decision_policies に展開します。SQLite の CHECK は別表を参照できないため、Permit と Require Approval に必要な委譲権限と一件以上の参照はスナップショットの CHECK で保証します。各参照の存在は展開先の NOT NULL と外部キーで保証し、途中の失敗は Decision ごとロールバックします。参照の追加・更新・削除は認めません。

承認、Permit の Grant 作成、claim、引き渡しでは、参照した全ての Policy の版と承認の対応・未失効を確認します。有効期限はセッション、委譲権限、全参照の期限の最小値です。評価後に一つでも根拠が取り消されれば、それ以後の操作は成立しません。監査イベントから許可を復元することもありません。

承認に伴う Request Approval と Grant の作成は同じ SQL 文に含まれます。Grant ID は申請 ID と一致し、申請と Decision への一意制約でも重複を防ぎます。Permit の場合は Request Approval を作成しません。

claim は発行記録の挿入と Grant の消費回数更新を同時に行います。取得要求の識別子は署名 nonce と別に保存します。同じ取得要求は新たな署名で再送しても再発行しません。個別承認の Grant は一回に限り、Permit の上限は明示された設定値を必要とします。失敗による回数の払い戻しは行いません。

発行途中、引き渡し前、結果不明の発行がある場合は、その Grant からの追加 claim を拒否します。結果不明時の復旧条件は Human が未決定のため、Permit にも自動再発行を認めません。引き渡しの更新が失敗した場合、呼び出し元はトークンを送信せず、Provider に失効を要求します。

## CLI ログインの保存と状態遷移

[0006](../../apps/broker/src/store/migrations/0006_cli_login.sql) は `cli_logins` に公開鍵、未検証の端末名、開始元 IP と国、開始時刻、確認コードのハッシュ、失敗回数（0〜5）、ロック時刻、最終照会時刻、承認者、Console セッション参照、承認・拒否時刻、確立する両セッションの ID と期限を追加します。確認コードの平文は保存せず、手続き ID と正規化したコードの SHA-256 だけを保持します。

手続きの開始では、署名鍵識別子と nonce のハッシュを主キーとし、既存の Workload Session に同じ鍵がない場合だけ、設計判断に沿って `600`（10 分）を指定する設定値 `CLI_LOGIN_LIFETIME_SECONDS` で定めた期限 `expires_at` とともに登録します。承認は、確認コードのハッシュ一致、失敗回数 5 回未満、pending、`expires_at` の期限内、登録した唯一の本人であること、かつ承認する Console セッションが未失効・未期限であることを単一の条件付き UPDATE で確かめます。拒否は pending かつ未期限のときだけ確定します。誤ったコードの送信では失敗回数を増やし、5 回目に同じ文でロック時刻を記録します。

照会では手続きごとの最終照会時刻を使って 5 秒以上の間隔を強制します。照会要求の nonce は `used_nonces`（`workload_sessions` を参照するため確立前には使えない）へ記録せず、間隔制限と確立時の一回限りの消費で重複を防ぎます。確立は、承認済み・未期限・登録した唯一の本人との一致・鍵の未重複を確かめて確定し、同じ文のトリガーが `human_sessions`（`kind = 'cli'`）、`workload_sessions`（`ml-dsa-65`、期限は CLI Human Session 以下）、`audit_events`（`cli_session_started`）を挿入します。

承認・拒否・ロックもそれぞれのトリガーが監査を追記し、いずれかの挿入が失敗すれば文全体をロールバックします。書き換え禁止トリガーにより、開始時の鍵・端末名・開始元情報・期限・確認コードハッシュと、確定後の承認・拒否・ロック・確立の各列は変更できません。現在、この保存層と HTTP 経路は本番入口に登録済みで、`CLI_LOGIN_LIFETIME_SECONDS`、`CLI_SESSION_LIFETIME_SECONDS`、`WORKLOAD_SESSION_LIFETIME_SECONDS` の設定読み取りにも接続していますが、必須設定群がすべて有効になるまで 4 経路とも 503 を返します。`CLI_SESSION_LIFETIME_SECONDS` と `WORKLOAD_SESSION_LIFETIME_SECONDS` の本番値は未決です。

## 取り消しの主体と権限根拠

[0005](../../apps/broker/src/store/migrations/0005_revocation_actor.sql) の revocations は、Grant、委譲権限、Policy の版、Policy Approval、Request Approval、Human Session、Workload Session の取り消しを記録します。対象の種類と ID、取り消した Human の ID、判断時点の権限根拠への参照 authority_reference、本人の Human Session ID、取り消し時刻を必須とし、UPDATE と DELETE は拒否します。Human とそのセッションの対応も検査します。元の承認者と承認時の権限根拠は変更しません。

取り消し API は主体を必須引数に取り、対象が未取り消しの場合だけ一文の INSERT … SELECT で記録します。AFTER INSERT トリガーが対象の revoked_at を更新し、既存の監査トリガーがイベントを追記します。いずれかが失敗すれば全てロールバックします。対象ごとに記録は一件だけで、再試行と存在しない対象は false を返し、記録も監査も増やしません。既存の revoked_at だけの履歴に主体を推測して補うことはしません。

Console のログアウトでは本人とその Console Session を記録し、authority_reference はその Human Session への参照とします。管理操作で誰に取り消し権限があるかと、その根拠の検証は呼び出し元の責務です。この記録機構は管理者の登録や認可規則を定めません。

## 発行と失効の状態機械

[0004](../../apps/broker/src/store/migrations/0004_issuance_tracking.sql) は次の遷移だけを許可します。同じ値への状態更新を含め、それ以外の組合せは ABORT し、監査も残しません。

| 状態列 | 遷移前 | 許す遷移先 |
| --- | --- | --- |
| state | claimed | issued、unknown、failed |
| state | issued | delivered（保留・失効要求がない場合） |
| state | delivered、unknown、failed | なし |
| revocation_state | not_requested | requested |
| revocation_state | requested | confirmed、failed、unknown |
| revocation_state | failed、unknown | requested |
| revocation_state | confirmed | なし |

失効遷移は issued または delivered の発行だけに許可します。結果は要求の後に記録し、再試行にも新たな requested が必要です。報告主体は broker と recipient を区別し、recipient は delivered に限ります。保存 API は recipient のセッションと申請元を SQL で照合します。broker の confirmed は終端なので、受領者の報告でも上書きできません。失効処理の担当に関する Human の判断は、この記録機構では決定しません。

発行 ID、Grant ID、取得要求 ID、claim 時刻は不変です。Provider の期限と結果時刻、引き渡し時刻は一度設定したら変更できません。Provider 結果を記録する更新には結果時刻が必要で、issued にだけ確認済みの期限を保存します。claimed には結果や失効状態を先に書き込めません。

引き渡し保留は issued に対して一度だけ記録します。理由は scope-mismatch、expiry-out-of-range、basis-changed に限定し、監査用の withheld_at と同時に保存します。保留後は引き渡せず、理由と時刻も変更できません。発行記録自体の削除も拒否します。

読み取り専用の issuanceStatus は申請元セッションにだけ Grant の有効期限、消費回数と上限、各発行の状態・期限・保留理由・失効状態と報告主体を返します。有効な根拠がない場合の期限は NULL です。期限の経過そのものは、呼び出し元が信頼できる現在時刻と比較します。利用できる可能性のある上限時刻は issued・delivered なら Provider の期限、unknown なら結果記録時刻に GitHub の最大有効期間 3600 秒を加えた値です。claimed・failed は NULL とし、NULL を失効確認とは扱いません。

## 発行と申請から根拠をたどる読み出し

[AuditStore](../../apps/broker/src/store/audit.ts) の traceIssuance と traceRequest は、それぞれ発行 ID と申請 ID から当時の根拠を読み出します。存在しない ID は null を返します。一回の SELECT で同じスナップショットを読み、取り消し済み・期限切れの根拠も除外しません。この読み出しは認可判断には使用しません。

返り値には、申請元 Workload と CLI の Human Session、Delegator、Decision の状態・outcome・reason、委譲権限の版と権限根拠、適用した全 Policy の版と Policy Approval の承認者・権限根拠、Grant、各発行の状態・時刻・引き渡し・失効結果を含めます。Permit の Request Approval は null です。個別承認では承認した Console Session と Human を返し、本人の拒否では申請の rejected と判断したセッションを返すため、Policy の deny と区別できます。再発行も発行 ID ごとに同じ Grant に結び付きます。

関連する七種の取り消し記録には、元の承認者とは別に、取り消した Human、Human Session、authority_reference、時刻を含めます。主体を保存していない過去の revoked_at から取り消し主体を推測しません。返す列を SQL で列挙し、申請本文・submission、human_sessions.token_hash、公開鍵や認証情報は返しません。

これは内部保存層の読み出しであり、公開経路は追加していません。監査を読める人と認可手段は Human の判断が必要です。

## 呼び出し元に残る確認

保存層は認証器や Policy 評価器ではありません。呼び出し元は署名、承認・取り消しを行う権限、実効権限全体の包含関係と動的条件を検証します。申請の正規化とハッシュ算出も呼び出し元が行います。保存層には信頼できる現在時刻と、Human が決めた各期限・上限を渡します。未設定値に既定値を補いません。

本人が [Policy の版を承認](../../apps/broker/admin-contract.md)すると、[0012](../../apps/broker/src/store/migrations/0012_self_policy.sql) のトリガーがその版の Permit と RequireApproval の対象を既存の `delegation_permissions` に記録します。これは Grant から参照するための派生データで、別の人が設定する権限ではありません。版を置き換えたり取り消したりすると、古い根拠も同じ操作で失効します。

引き渡しの更新は Broker 内での確定点です。更新後にネットワークが切れても、受領者が受け取ったことまでは証明できません。配送の再開・再取得は実装せず、取り消しが確定点より後だった場合の未達分も自動的に送り直しません。

秘密鍵、トークン、Cookie の値を受け取る保存 API はありません。トークンのハッシュを残すかは Human の未決事項なので、その列も追加しません。監査イベントは追記専用で、承認、拒否、期限切れ、取り消し、claim、引き渡しに加え、issued、issuance_unknown、issuance_failed、withheld、revocation_requested、revocation_confirmed、revocation_failed、revocation_unknown を記録します。発行行の更新と監査の挿入は同じ文で確定し、監査に失敗すれば状態も更新しません。取り消しの主体と権限根拠は revocations に保存します。管理判断の認可と完全な監査出力は管理・HTTP 層との統合時に補います。

## 定期メンテナンス

Broker の scheduled ハンドラーは 5 分ごとに、Cloudflare が渡す予定時刻を Unix 秒に変換して処理します。HTTP 要求の時刻や実行開始時の時計は使いません。DB が未設定、不正な時刻、SQL の失敗は例外として実行を失敗させ、成功として扱いません。DB が未設定の場合は保存処理を行いません。

一回の実行で、保持期限が予定時刻より前の使用済み nonce を最大 100 件削除し、承認期限に達した pending の Require Approval 申請を最大 100 件 expired にします。nonce の保持期限が予定時刻と等しい行と、それより後の行は残します。削除後の古い署名は、nonce を消費する前の時刻検査で 401 になるため再受理しません。申請の更新条件は読み出し時の期限切れ確定と同じで、トリガーが監査も同時に記録します。重複実行でも申請ごとの期限切れ監査は一件です。

5 分間隔は要求ごとの掃除を避けて保存処理をまとめるため、各 100 件の上限は一回の書き込み量を抑えるための実装上の定数です。残件は次回以降に処理します。件数上限は走査量や処理遅延の上限ではなく、期限の有効性は各要求でも検査するため掃除の完了には依存しません。nonce の削除と申請の更新は別々の文であり、後者が失敗しても前者は戻りません。次回は未処理の申請を再試行できます。

監査イベント、発行記録、取り消しの記録や状態は削除・変更しません。期限切れの監査だけを追記します。これらの保存期間と改変対策、開始元 IP と国の保存期間、期限切れのログイン手続きを定期掃除の対象に含めるかは Human の未決事項です。現在の定期メンテナンスではログイン手続きの表を掃除しません。

## 検証範囲

[保存層テスト](../../apps/broker/test/store.test.ts)は実際のマイグレーションと実装の SQL を node:sqlite で実行します。各操作を一文に閉じたうえで、競合する操作の順序と、claim・Provider 応答・引き渡しの間に取り消しが入る位置を列挙します。失敗注入では Decision と全 Policy 参照、承認、claim の部分更新が残らないことを確認します。根拠なしの Deny と評価失敗、正の判断に対する根拠必須制約、複数参照のそれぞれの取り消しと期限切れ、拒否された操作が承認監査を残さないことも検査します。全七種の取り消しについて主体の記録、再試行の不変性、記録の UPDATE・DELETE の拒否、監査失敗時の全体ロールバックを確認します。

発行状態と失効状態の全組合せを表から列挙し、許可された遷移の成功と禁止された遷移の ABORT、監査への影響を検査します。受領者・報告主体の制約、保留後の引き渡し拒否、一度設定した値の不変性、監査失敗時のロールバック、状態照会、issuances と audit_events に token を含む名前の列がないことも確認します。

[監査読み出しテスト](../../apps/broker/test/audit.test.ts)では、複数の Policy、Permit の再発行、個別承認、Deny と本人の拒否・評価失敗の区別、七種の取り消し主体、結果不明・引き渡し保留・失効結果を合成データで確認します。返り値の JSON に合成トークン、Cookie、セッショントークンのハッシュや申請本文が含まれず、読み出しが保存内容を変更しないことも検査します。

この結果は Cloudflare D1 実体での確認ではありません。D1 のトリガー、制約、RETURNING の動作と、HTTP・Provider を含む引き渡しは、接続時に別途検証します。

[メンテナンステスト](../../apps/broker/test/maintenance.test.ts)は node:sqlite で境界時刻、件数上限、重複実行、監査失敗時のロールバック、既存記録の保持と削除後の署名再送の拒否を確認します。主体を指定して Grant を取り消した後、処理の前後で revocations の全行も比較し、件数と内容が変わらないことを検査します。本番入口の scheduled ハンドラーも Miniflare から二回起動し、ローカル D1 で nonce の境界と申請・監査の確定を検査します。

[CLI ログインテスト](../../apps/broker/test/cli-login.test.ts)は node:sqlite と実マイグレーションを使い、鍵差し替えと開始再送の拒否、5 回誤入力によるロック、5 秒間隔と `Retry-After` の強制、委譲権限がない本人の承認と確立、複数人登録時の拒否、Console セッションと CSRF 検査、監査やセッション挿入失敗時のロールバック、不変トリガー、D1 内の確認コード平文非保存、設定欠落・依存未注入時の 503、削除済みの旧試作経路での 404 を検査します。

2026-12-14 に Linux x64、Node.js 26.12.1、pnpm 11.25.0、Miniflare 5.20261019.2-beta、workerd 1.20261019.1 でメンテナンス・保存層・署名の 255 テストが成功しました。cf build の出力設定に 5 分間隔の scheduled trigger が含まれ、prebuilt dry run も成功しました。指定版 Node.js、リモート Workers/D1、Cloudflare による cron の配信と本番負荷での処理量は未検証です。ローカル D1 の結果は本番 D1 の保証とは区別します。
