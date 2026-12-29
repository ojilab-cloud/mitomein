# Windows ホストサービスの初回セットアップ条件

[ホスト鍵の登録準備](HOST-KEY.md) · [実行基盤の信頼範囲](../../docs/extensions/workload-identity.md)

初回セットアップは、サービス配備、鍵生成、サービス主体での再確認に分けます。現在実装したのは、固定サービス構成の定数と、生成時に指定する候補の鍵 owner/DACL の純粋な検査だけです。配備、鍵生成、サービス起動、登録署名は実装していません。この文書は管理者操作や実鍵の作成を許可するものではありません。

配備とは別に、鍵を使わないサービスを一回だけ試して取り除く[試験フロー](service-trial/README.md)があります。サービスの構成の合否は[構成照合部品](service-trial-inspection/README.md)だけが判定します。[試験専用の管理 EXE](service-trial/entry/README.md) は実際にサービスを作成します。合成検査の成功は Windows での動作や実行許可を意味しません。

運用鍵の生成とは別に、固定の新規名の試験鍵を一件だけ作って削除する[試験部品](machine-key-trial/README.md)があります。Windows では未実行です。

## 固定するサービス主体

| 項目 | 初回構成 |
| --- | --- |
| サービス名 | MitomeinHyperVHostEvidence |
| 実行アカウント | NT SERVICE\MitomeinHyperVHostEvidence。専用 virtual account を使う |
| プロセス | SERVICE_WIN32_OWN_PROCESS。ほかのサービスと共有しない |
| 起動 | 手動。配備だけでは起動しない |
| service SID | SERVICE_SID_TYPE_UNRESTRICTED。対応する専用 SID がトークンに有効であることを別途確認する |
| 必要特権 | SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO で明示する。SeImpersonate と SeAssignPrimaryToken を含めない |

UNRESTRICTED は service SID を通常のトークンに追加する設定であり、管理者や LocalSystem への昇格ではありません。RESTRICTED 型の追加制限を設定しないという意味です。設定の変更そのものには管理権限が必要で、値の確認だけでは実際の実行トークンを証明できません。専用 SID は Windows に固定アカウント名を解決させて取得し、入力された任意 SID を採用しません。

LocalSystem を常用せず、Administrators や Hyper-V Administrators などのグループにも追加しません。今回の範囲に Hyper-V 管理情報の読み取りや外向き通信は含めません。必要になる権限は、その機能を追加するときに個別に確認します。

### 必要特権の制限

必要特権を設定しないと、SCM はアカウントの既定の特権をプロセスのトークンに残します。[サービスの主体確認](service-runtime/README.md#実行主体の確認)は SeImpersonate と SeAssignPrimaryToken を無効な状態でも拒否するため、配備では次を満たす必要があります。

- 必要特権の一覧を明示して設定し、主体確認の許可リストにある特権だけを載せます。特権を増やす目的では使いません。
- 設定後に構成を読み返し、未設定や許可リスト外の特権があれば配備を完了としません。
- 実際のトークンは起動時の主体確認で別に検査します。構成の値だけでは、トークンから特権が除かれた証拠にしません。

これは配備時の要件の記録です。設定する処理は実装しておらず、実機でも確認していません。載せる特権の一覧は、配備の承認で本人が決めます。

## 実鍵なしの検査

通常権限の Windows PowerShell 5.1 x64 で check-host-setup.ps1 の CompileOnly または TestPublicData を選びます。無指定では CompileOnly です。いずれも Add-Type と標準 .NET Framework だけを使い、サービス、鍵、トークン、レジストリ、TPM、ソケットにはアクセスしません。実行ポリシー、WDAC、Constrained Language Mode に拒否された場合は保護を解除せず停止します。

- CompileOnly は HyperVHostSetupPolicy.cs をコンパイルし、候補の固定サービス構成を出力します。
- TestPublicData は合成 service SID で owner/DACL を構築し、バイナリ表現を再読取します。別 owner・group、継承、保護なし、空 DACL、余分な許可、過大な権限、別 SID、deny ACE を拒否し、呼び出し元の変更が次の候補を変えないことを確認します。

結果の provisioningReady は常に false です。合成 SID の検査は、Windows に実在する専用サービスとの対応を確認しません。成功しても、実機にサービスや鍵が存在すること、PCP が候補 DACL を適用できること、物理 TPM による保護は未確認です。

## 候補の鍵 owner と DACL

候補は owner と primary group を SYSTEM とし、継承を無効にした DACL に専用 service SID への GENERIC_READ 一件だけを置きます。作成した管理者、Administrators、対話ユーザー、共有サービスアカウントへの利用 ACE は置きません。サービス自身に WRITE_DAC、WRITE_OWNER、DELETE、GENERIC_ALL は与えません。検査はこの構成だけを受理し、任意の ACL の実効権限を推定する評価器にはしません。

このマスクで PCP の署名・属性・DACL 読み取りに必要十分かは未実測です。作成前の Security Descr 設定、SYSTEM owner の指定、finalize 後の保持を PCP が安全に実行できることも未確認です。候補を作れることを、実鍵に適用できる証拠にはしません。

SYSTEM owner は OS を信頼する境界です。owner の暗黙の権限や管理者の権限回復まで排除する保証はありません。作成主体の既存ハンドルは DACL 変更で失効しないため、信頼する provisioner の終了とハンドル解放が必要です。対話ユーザーの任意プロセスから署名できないことは、最終 DACL と実トークンによる拒否を別々に確認します。

## 管理者操作を依頼する前の条件

現在は次の条件が未解決のため、配備・生成プログラムを実装していません。サービスだけの空実装、鍵を一度作ってから制限する処理、失敗時に鍵を削除する処理で代用しません。

1. 固定 PCP が Security Descr Support を提供し、永続化前に必要な owner/DACL を指定できる根拠を確認します。既定 DACL で finalize してから絞る手順は採用しません。
2. 信頼する作成主体と必要な特権を確定します。SYSTEM owner を設定できない場合に owner を変更して続行したり、作成のために通常サービスを LocalSystem 化したりしません。
3. GENERIC_READ の実際の利用範囲、属性の読み取り、PCP の SD 設定の保持を確認する試験計画を定めます。実鍵が残る可能性と、残った場合の判断者を本人に示します。
4. 対話ユーザーやエージェントが変更できない配布元・配置先を確定します。実行ファイル、設定、DLL 探索先と親ディレクトリを保護し、信頼する本人が成果物とハッシュを照合します。書き換え可能な checkout、ユーザーの一時ディレクトリ、共有フォルダーから昇格実行しません。保護先へのコピーだけでは元ファイルの真正性は保証できません。

## 実配備時に本人へ依頼する承認

前提が解決した後も、配備と生成は一括して実行しません。実行対象のコミットと成果物ハッシュ、Windows build、PowerShell 版と bit 数、変更対象の完全なパス、実行主体、失敗時の残存物を示し、本人が各段階を明示承認します。

1. **配備の承認**では、固定名サービスの新規登録、専用 virtual account、own process、手動起動、service SID 設定、[必要特権の制限](#必要特権の制限)、配布先と SCM の ACL を対象にします。同名サービスや既存配置先を見つけたら上書きせず中止します。通常ユーザーに配置物の変更、サービスの構成変更・起動・制御を許可しません。SCM の回復操作は設定せず、異常終了後の自動再起動を無効のままにします。応答しない TPM に対して終了と再起動を繰り返さず、再開を本人の操作に限るためです。回復操作がないことを含めて実際の構成と ACL を読み返して照合し、サービスは未起動のまま止めます。
2. **生成の承認**では、固定名 Mitomein.HyperV.HostEvidence.v1 の machine key を Microsoft Platform Crypto Provider に新規作成することだけを対象にします。P-256、Export Policy=0、Key Usage=2 と保護済み owner/DACL を永続化前に指定します。既存鍵は再利用・上書き・削除しません。存在確認との競合は overwrite 無指定の作成 API による NTE_EXISTS で拒否します。
3. **サービス主体での再確認の承認**では、専用 SID の有効なトークンで固定鍵を開き、生成時と再オープン後の公開鍵・必須属性・owner/DACL を照合します。ハードウェア属性、TPM 2.0、PCP Name、machine scope、export=0、usage=2、利用者制限が不明なら止めます。物理 TPM の保護は信頼する Windows ホスト上で本人が別途確認し、これらの属性だけから物理 TPM と vTPM を区別しません。
4. **登録の承認**では、別経路での公開鍵指紋照合と、新鮮な登録チャレンジに対する専用の所持証明を対象にします。署名処理は後続であり、この段階の検査から呼び出せません。PCR や第三者 TPM 証明を初期条件に追加しません。

未確認の条件が一つでも残る間は、登録完了や運用可能と表示せず、署名処理を有効にしません。ホストの登録は VM の利用許可や GitHub 権限を付与しません。

## 中断と復旧

鍵を作る前の失敗では、実鍵を作らず停止します。配備途中の状態は本人へ報告し、自動でサービスや配置先を削除しません。生成開始後の結果が不明なら、既存鍵を開き直して成功扱いにしたり、削除して再生成したりしません。未検証の鍵が残った可能性を記録し、それ以上の生成を止めます。

通常サービスの停止は利用を止める操作であり、鍵削除や Broker 上の登録失効とは別です。鍵紛失や交換、TPM のクリア、再インストールを初回セットアップの復旧機能に含めません。これらが必要なら本人が別途判断し、旧登録の許可を新しい鍵へ移しません。

## 参照する Windows の契約

- [SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info) は UNRESTRICTED と RESTRICTED のトークンへの追加条件を定めます。
- [SERVICE_REQUIRED_PRIVILEGES_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_required_privileges_infow) は、サービスに残す特権の指定と、未設定時の扱いを定めます。
- [Key Storage Property Identifiers](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers) は Security Descr と Security Descr Support を定めます。前者は永続鍵の属性であり、PCP での finalize 前の適用成功は実測していません。
- [NCryptSetProperty](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsetproperty) は owner/DACL の指定フラグを定めます。
- [NCryptCreatePersistedKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey) は machine scope と、overwrite 無指定時の NTE_EXISTS を定めます。
