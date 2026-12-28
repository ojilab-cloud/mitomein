# Hyper-V の登録情報と現在の鍵解決

[今後の拡張](README.md) · [Attestation と UV](authentication-freshness.md) · [保存の責務](../design/storage.md)

## 信頼の起点と登録の効果

ホスト登録には、本人が確認した物理 TPM 保護鍵を必須とします。Windows の OS、Hyper-V、ホスト側の証明サービスを信頼し、起動 PCR の検査は対象にしません。ゲストの識別単位は VM、本人が登録した OS 利用者、提示鍵の組です。OS 利用者とゲスト鍵の対応は本人の登録を信頼します。同じ OS 利用者のプロセスは同じ信頼域として扱い、ホストが実際の署名者のプロセスや UID を VM 内で観測できるとは保証しません。

登録は、本人とホスト鍵、またはホスト登録と VM・OS 利用者・Workload・ゲスト鍵の対応を保存する操作です。登録だけでは VM 利用許可や委譲権限は生じません。Policy の確定、現在の VM 利用許可、VM の稼働と世代、UV、要求鍵の所持、証明の鮮度は、それぞれの検証者が別に確認します。全 VM を対象とする Policy を作成することと、特定の VM の鍵を登録することも別の操作です。

## 登録検証と保存の境界

[内部 registry](../../apps/broker/src/store/hyperv-registry.ts)は、信頼する登録検証者を明示的に受け取ります。ホスト登録では、本人が物理ホスト上で対象鍵の TPM 保護に関する Windows の報告を確認し、Console の公開鍵指紋と全桁を照合して承認します。Broker は登録用の署名で鍵の所持を確認します。本人の確認とホストの報告を根拠とし、Broker が物理 TPM による鍵保護を独立に証明したとは扱いません。申請者が送ったフラグを本人確認の代わりに使いません。ゲスト登録の検証成功は、同じ本人の承認と、指定したホスト登録 ID 上の VM・OS 利用者・Workload・提示鍵の対応確認を意味します。解除の検証成功は、その本人による対象登録 ID の解除判断を意味します。

ホストとゲストの登録・解除には、検証者が認証した Console の確認情報を型でも必須とし、監査と challenge の消費・取り消しを伴う保存経路だけを使います。ゲストの検証者も本人用の公開 router から接続します。ホストとゲストの確認用途は区別し、未監査で直接登録・解除する別経路は設けません。

保存処理は、未検証の候補を登録情報として受け入れません。候補と検証結果を複製し、検証成功した結果だけから保存値を作ります。失敗、例外、不正な形、未登録・別人の所有関係、重複は保存せず、登録 ID を返しません。ホスト鍵は Web Crypto で P-256 公開点として取り込めることも確認します。ゲスト鍵は ML-DSA-65 の公開 JWK に限定し、標準パッケージで形式を確認して Thumbprint を計算した後、Web Crypto で検証用公開鍵として取り込めることも確認します。公開メンバーだけを保存し、秘密鍵や任意の追加メンバーは保存しません。

本人承認や TPM 確認の実装を、この保存処理で代替しません。[Console 用 handler](../../apps/broker/src/http/console-hyperv-hosts.ts)は、既存の本人セッションと CSRF 検査、登録専用の署名、全桁指紋と物理ホストの確認同意を検証し、同じ registry の登録・解除経路へ渡します。[公開 router](../../apps/broker/src/app.ts)は既存と同じ Cookie 認証で4経路を接続します。CLI 署名による代替認証は受け付けません。Windows との実通信と本番反映は別途確認します。内部試験用の検証者を製品で注入し、未確認の入力を検証成功に変換することは、この契約に反します。

## Console 本人による登録と解除

[Console のホスト登録・解除画面](../../apps/console/README.md#hyper-v-ホストの登録と解除)は、本人の既存 Console セッションで challenge を取得し、専用サービスの署名付き packet と全桁指紋、物理ホスト上で保護報告を確認した明示同意を提示する操作を提供します。challenge と packet は本人が手動で転送し、Agent に預ける必要はありません。画面は署名対象の raw 公開点から SHA-256 を計算して64桁を表示し、別経路の指紋を空欄に入力して全桁照合し、既定 off の確認欄を選ぶまで送信しません。候補変更後は照合と同意を破棄し、変更前の非同期計算結果を反映しません。packet を保存領域、ログ、URL に出力しません。

登録時点にも同じ有効セッション、CSRF、challenge の対応と期限を確認します。未確認の boolean だけで鍵を登録せず、署名の成功を TPM の独立証明として扱いません。

以下の HTTP パスは Broker の router に接続されています。handler の応答は no-store、no-referrer です。Cookie は既存の本人専用 Console セッションを使い、POST には同一 origin の Origin と application/json を要求します。クエリーは拒否し、未定義パスとメソッド違いは認証前に404・405を返します。POST 本文は宣言された Content-Length だけでなく、読み取る実バイト数を10 KiBまでに制限し、超過や不正な JSON は400で拒否します。

| method とパス | 入力と出力 |
| --- | --- |
| POST /v1/console/hyperv/hosts/challenges | 空オブジェクト。challenge、brokerOrigin、issuedAt、expiresAt を返す |
| POST /v1/console/hyperv/hosts | payload、signature、fingerprint、confirmedPhysicalTpm。成功時201と登録 id |
| GET /v1/console/hyperv/hosts | 本人の hosts。一件ごとに id、fingerprint、createdAt、revokedAt。解除済みも含む |
| POST /v1/console/hyperv/hosts/removals | 明示した id と confirmed。成功時200と id、revoked |

payload と signature はパディングなしの正規 Base64url です。fingerprint は65バイトの raw P-256 公開点の SHA-256 を小文字64桁 hex で表します。本人が物理ホストで得た指紋と全桁を照合し、confirmedPhysicalTpm を true にして確定します。解除では confirmed を true にして明示した登録 ID だけを対象とし、同じ本人の現在有効なセッションを必要とします。未ログインは401、CSRF 等の拒否は403、不正・未確認・競合の登録または解除は409、設定や認証依存の利用不可は503です。変更の自動再送は行いません。

登録の署名対象は UTF-8 JSON の固定長配列です。受領 bytes 自体を P-256 ECDSA/SHA-256、64バイトの P1363 署名で検証します。オブジェクトを含めず、同じキーの重複による解釈差を避けます。証言用の用途とは分離します。

| 位置 | 型と値 |
| --- | --- |
| 0 | 文字列 mitomein-hyperv-host-registration-v1 |
| 1 | 設定した Broker origin と完全一致する文字列 |
| 2 | Console の32バイト乱数 challenge の Base64url 文字列 |
| 3 | issuedAt。非負整数の Unix 秒 |
| 4 | expiresAt。整数の Unix 秒。発行から300秒と Console セッション期限の早い方 |
| 5 | raw P-256 非圧縮公開点の Base64url 文字列 |
| 6 | 次の固定順のローカル Windows 保護報告配列 |

| 報告の位置 | 型と受理する値 |
| --- | --- |
| 0 | 文字列 windows-pcp-tpm2-v1 |
| 1 | 文字列 Microsoft Platform Crypto Provider |
| 2 | boolean true。provider の hardware 属性を確認 |
| 3 | 整数2。ローカルの TPM 2.0 を確認 |
| 4 | boolean true。PCP TPM2 name の取得成功を確認 |
| 5 | boolean true。machine 鍵を確認 |
| 6 | 整数0。export policy を確認 |
| 7 | 整数2。sign-only の key usage を確認 |
| 8 | boolean true。専用サービス用の鍵アクセス制限を確認 |

専用サービスは、自身のサービス権限で固定 provider と専用 machine 鍵を調べ、上記の全条件を確認した場合だけ登録署名を作成します。公開報告に SID、DACL、OS 識別子、PCP name 本体を含めません。この報告は信頼する Windows とサービスのローカル申告であり、本人の物理確認は別の明示同意です。第三者の TPM 証明、起動 PCR、TPM 真正性を Broker が独立に確認したとは主張しません。

ホスト側の登録専用の署名は、[未接続の試作](../../scripts/hyperv-peer/service-enrollment/README.md)として、合成 CNG とローカルの Broker で照合しました。実行入口はなく、実鍵と Windows では確認していません。

[0014](../../apps/broker/src/store/migrations/0014_hyperv_enrollment.sql)の短命 challenge 表は、hash、本人、Console セッション、発行時刻、期限だけを保持します。登録候補や新しいログインセッションは保存しません。登録確定で challenge 行を削除し、次の challenge 発行で期限切れを最大100件削除します。利用が止まった場合は期限切れ行が残りますが、期限検査は削除に依存しません。既存 scheduled 入口は変更していません。

登録操作の不変な監査表には actor と Console セッション、対象登録 ID、種類、時刻、署名した payload の digest、challenge hash、確認根拠の version だけを残します。解除では署名 payload と challenge を使わず、両 hash は null です。署名全文、生 challenge、報告全文、指紋、OS 情報は保存しません。登録行と同じく期限を定めず保持し、監査から許可を推定しません。

登録と actor 監査は D1 の原子的 batch、解除と actor 監査は単一 INSERT の trigger で確定します。監査または audit_events の書き込み失敗では変更を残しません。確定時にも本人セッションと challenge を検査し、同じ challenge の並行使用、解除後の再送、REPLACE による監査の消去を拒否します。解除は本人の未確定 challenge もすべて取り消すため、解除前に重複として拒否した packet や別タブの古い確認を使って再登録できません。別タブで続ける場合も新しい challenge を取得します。既存登録と同じ鍵でも新しい challenge と再確認で新規登録 ID を作るため、旧 ID は復活しません。

## ゲスト登録の内部確認と原子的保存

[内部のゲスト検証者](../../apps/broker/src/domain/hyperv-guest-registration.ts)は、認証済み Console Session を受け取り、本人が明示した親登録 ID・VM ID・数値 UID・Workload・別経路の Thumbprint 全43文字へ challenge を束縛します。登録候補の boolean だけでは受理せず、明示確定、全桁の等値照合、[登録専用 PoP とホスト観測の照合](hyperv-guest-registration-pop.md)を要求します。UID は正規の十進文字列で保存します。Cookie/CSRF の認証責務は [ゲスト handler](../../apps/broker/src/http/console-hyperv-guests.ts) が担い、この内部部品は HTTP 認証器ではありません。

[0015](../../apps/broker/src/store/migrations/0015_hyperv_guest_enrollment.sql)は、用途をホストと分離した短命 challenge 表と不変な guest action 表を追加します。challenge は hash、本人と Console Session、親登録 ID、固定対象の digest、発行時刻と期限だけを保持します。固定対象の digest は用途・origin・親登録 ID・VM・数値 UID・Workload・期待 Thumbprint の固定順 JSON UTF-8 bytes の SHA-256 です。用途は `mitomein-hyperv-guest-target-v1`。候補 packet や生 challenge は保存しません。期限は最大300秒かつ Session 期限以内で、次の発行時に期限切れを最大100件掃除します。

登録 action は actor と Session、guest ID、種類、時刻、challenge hash、対象・PoP・ホスト観測の digest、照合時刻、最短期限、確認 version を記録します。解除 action は actor と対象 ID、時刻、確認時刻と Session 期限、解除 version を記録し、署名・challenge の digest は null です。生 packet、指紋、OS 情報を監査へ複製せず、解除済み登録と同じく期限なく保持します。

登録行と action は D1 の原子的 batch で確定します。action の trigger は現在有効な同一本人の Console Session、未解除の親、challenge の所有・親・対象 digest・期間、照合後から確定までの期限を検査し、単回消費と audit event を行います。registry は暗号処理後に必須の時計を再読し、SQL もその確定時刻で検査します。親照会や検証開始時の時刻を有効性の予約には使いません。監査失敗では登録行も残りません。

個別解除は actor action の単一 INSERT と trigger により guest の解除と監査を確定します。本人の Session と期限を登録と同様に再検査し、その本人の未確定ゲスト challenge をすべて取り消します。既に親が解除済みでも、同一本人は子の明示解除を記録できます。ホスト解除にも0015の追加 trigger から同じ取消しを加え、配布済み0014の SQL は変更しません。どちらの解除でも監査失敗時は取消しを含めてロールバックします。

同じ challenge の並行利用は一件だけ確定し、重複として失敗した packet も解除後には使えません。再登録は新 challenge・再確認・新 ID を必要とし、旧 ID と旧個別 Policy を復活させません。親解除が登録より先なら登録を拒否し、登録が先なら親解除後に子を解決できなくなります。公開 router と本人 Console は接続済みですが、Windows サービスと本番への migration 適用は未接続・未実施です。VM 利用許可、Policy、Session、Grant、Credential は作成しません。

## Console 本人によるゲストの登録 API

ホストとゲストの handler は、同じ Cookie 本人認証、sole Human、同一 Origin/CSRF、query 拒否、no-store・no-referrer と実バイト数制限を共有します。ゲストの登録 POST だけ32 KiB、challenge・解除と既存ホストは10 KiBを上限とし、宣言長と実際の UTF-8 バイト数の双方で超過を400にします。PoP payload の16384文字、署名3309バイト、観測 payload の4096バイトと署名64バイトの上限は変えません。

| method とパス | 入力と出力 |
| --- | --- |
| GET /v1/console/hyperv/guests | 本人の guests。id、host、vm、正規十進文字列 uid、workload、thumbprint、createdAt、revokedAt、hostRevokedAt。公開鍵や packet は返さない |
| POST /v1/console/hyperv/guests/challenges | host、vm、数値 uid、workload、別経路の thumbprint。challenge、brokerOrigin、issuedAt、expiresAt を201で返す |
| POST /v1/console/hyperv/guests | target、challenge、issuedAt、expiresAt、pop、observation、confirmed。201と新規 id |
| POST /v1/console/hyperv/guests/removals | id と confirmed。200と id、revoked |

登録の target は challenge 発行時の5メンバーと同一です。pop は CLI が返す4メンバー、observation は payload と signature の正規 Base64url とします。confirmed は true を必要とします。未ログインは401、本人や CSRF の拒否は403、設定・認証依存・一覧取得の利用不可は503です。認証後の challenge 発行・登録・解除は、未確認・対象不一致・期限切れ・競合に加え、検証や保存中の依存失敗も409になります。409だけでは拒否と結果不明を区別できないため、同じ操作を自動再送せず、一覧を読み直して現在の登録状態を確認します。CLI 署名による代替認証や、packet 内のホスト鍵を信頼する経路は設けません。

[本人のゲスト画面](../../apps/console/README.md#hyper-v-ゲストの登録と解除)は有効な親登録 ID・ホスト指紋を示し、別経路のゲスト指紋・VM・UID・Workload を本人が入力して固定します。CLI に渡す JSON は既存7メンバーだけです。対象を変更すると、Console が保持する challenge と packet、確認を破棄します。Broker 側の challenge は対象の変更では取り消されず、使用や解除による取消しがなければ期限（最長300秒）で失効します。一覧は親解除済みを利用不能と表示し、再登録でも旧 ID を復活させません。Windows 用署名サービスは未接続と明示し、署名済みの正規観測なしには登録しません。

## D1 が保持する事実

[0013 の migration](../../apps/broker/src/store/migrations/0013_hyperv_registrations.sql)は、既存の D1 に登録情報だけを追加します。

| 登録 | 保存する対応 |
| --- | --- |
| ホスト | 新規登録 ID、本人 ID、P-256 の非圧縮公開点、登録時刻、解除時刻 |
| ゲスト | 新規登録 ID、親ホスト登録 ID、VM ID、OS 利用者 ID、Workload、公開 JWK、Thumbprint、登録時刻、解除時刻 |

ホスト登録 ID は証言のホスト識別子と Policy の対象識別子に使います。端末名や公開鍵そのものを登録 ID の代わりにしません。OS 利用者 ID は、本人がゲスト鍵との対応を登録する安定した識別子です。ホストによる VM 内の UID 取得や、実際の署名プロセスの識別を意味しません。Workload は DA の主体識別子であり、CLI の一時セッションを自動作成しません。

有効な同一ホスト鍵の二重登録、有効な同一ホスト登録内の Workload またはゲスト鍵の重複を一意制約で拒否します。既存登録の上書きや鍵更新は提供しません。鍵の変更には解除と新規登録が必要です。ゲストの保存は、登録行と登録 action の2つの INSERT を一つの原子的 batch で確定します。登録行の INSERT は親ホストが未解除であることを、action の trigger は所有者・Session・親・challenge を検査します。action が拒否されれば登録行も残りません。この保証は batch の原子性に依存するため、2文を個別に実行しません。親の解除と競合した場合、先に保存されても解除後の解決はできず、解除後に保存しようとすれば拒否します。

解除済みの行も保持し、登録内容の変更、解除の取り消し、行の削除を DB の制約で禁止します。これは、古い登録 ID の再利用と、新しい登録による古い条件の復活を防ぐためです。本人と登録対応の所有者は Broker の D1 であり、この最小実装では解除済み ID を期限なく保持します。証明ごとのセッション、失効リスト、権限の写しは作りません。

## 現在の鍵の解決と解除

ホストの解決は本人 ID とホスト登録 ID、ゲストの解決は本人 ID と親ホスト登録 ID とゲスト登録 ID で行います。session を使い回さず、D1Database の primary への操作を毎回使い、ゲストと未解除の親ホストを一度の JOIN で読みます。別人、別ホスト、解除済み登録、DB 障害では検証済みの値を返しません。

ホストの解決結果は既存のホスト証言検証器へ渡せる公開点を含みます。ゲストの解決結果は VM・OS 利用者・Workload・公開 JWK と提示鍵 Thumbprint を含み、後続の要求署名アダプターが照合に使えます。登録 ID だけで要求を認証せず、申請元と鍵の所持、チャレンジの消費は要求検証者の責務として残します。

ホスト解除後は、その配下のゲストをすべて解決できなくなります。子の行を一括更新せず、親の解除状態を唯一の判定根拠にします。同じ公開鍵でホストを再登録しても新しい登録 ID になり、旧ホストの子や旧 ID を指定した条件は復活しません。子の一意制約は親登録 ID ごとなので、旧ホストの子が新しいホスト登録を妨げることもありません。個別ゲストの解除と再登録も別の登録 ID になります。内部の個別 Hyper-V Policy はゲスト登録 ID を必須とし、信頼済み現在状態の有効なゲスト登録 ID と等値照合します。ホスト・VM・Workload・鍵が同じでも、新規登録 ID は旧個別 Policy に一致しません。全 VM Policy も現在有効なゲスト登録を必須としますが、特定の登録 ID には限定しません。どちらも登録の有効性と委譲許可を別に要求します。D1 registry からこの現在状態を構成する製品の認証器は未接続です。

解決結果は読み取り時点のスナップショットであり、有効性を予約するものではありません。解決直後の解除と DA の発行確定との競合を防ぐには、発行側で現在状態の再確認と確定の原子的境界が必要です。この登録単位では発行を行わず、既発行証明や Credential の即時失効も保証しません。

## 配備互換性と検証範囲

0013 は新規テーブル・索引・トリガーの追加だけです。0001〜0012、既存の view とデータ、製品の保存形式、DB binding、デプロイ設定、公開入口は変更しません。旧 Worker は追加前と同じテーブルを使えます。新しい内部登録機能を利用する環境では先に 0013 の適用が必要です。Console のホスト登録・解除の入口には0014、Console のゲスト登録・解除の入口には0015も必要です。router の接続と、本番への migration 適用・配布は区別し、本番反映には別途承認が必要です。

[ローカル D1 の検査](../../apps/broker/test/hyperv-registry.test.ts)は既存 schema と合成データの保持、未承認・別人の拒否、同時登録の一意性、親解除と子保存の競合、解除後の解決停止、再登録後の旧 ID 非復活と子の再登録、権限の非作成を対象にします。[既存の発行判定検査](../../apps/broker/test/authentication-freshness.test.ts)では、同じホスト・VM・Workload・鍵でも別登録 ID は個別 Policy で拒否し、全 VM Policy では現在有効な登録として扱えること、登録 ID 欠落時は両方で拒否することを確認します。[登録確認のローカル D1 検査](../../apps/broker/test/hyperv-enrollment.test.ts)は、実 router を通じて Cookie 認証、CSRF、no-store・no-referrer、本文サイズとクエリーの拒否、別セッション、未同意・指紋不一致・署名改変・別用途・別 origin・保護報告不足、並行登録、重複、REPLACE、監査失敗ロールバック、解除後の旧 packet 拒否と新 ID の再登録、期限切れ・セッション撤回、秘密非保存を確認します。[ゲスト登録のローカル D1 検査](../../apps/broker/test/hyperv-guest-enrollment.test.ts)は、公開 router を通じて challenge 発行、実 ML-DSA-65/P-256 署名による登録、並行・再送の拒否、一覧の公開項目、解除を確認します。内部境界では、確認不足、別 Session、並行再送、旧 packet、解除・再登録、最短期限と Session 撤回、親解除との競合、監査失敗時のロールバックと秘密非保存、権限非作成を確認します。実 Windows、TPM の真正性、本人による物理確認や OS 利用者と鍵の対応登録、実ホストの証言、リモート D1、本番の発行確定との競合は未検証です。
