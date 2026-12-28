# Windows ホスト鍵の登録準備

[接続元の試験](README.md) · [初回セットアップ条件](HOST-SETUP.md) · [実行基盤の信頼範囲](../../docs/extensions/workload-identity.md)

この inspector は、本人が今後生成を承認する専用の machine-scope 鍵について、公開鍵とローカル属性を読み取ります。登録機能や署名機能ではありません。Windows OS、Hyper-V、将来のホストサービスを信頼する前提で使い、物理 TPM 2.0 による保護は別途確認します。PCR や起動状態の Quote は初期条件に含めません。

## 試験鍵と運用鍵の分離

既存の HyperVSignedObservation は無名一時鍵だけを内部で生成します。鍵名、既存鍵ハンドル、外部の署名器を渡す入口はありません。運用鍵を使った合成観測の署名は実装しません。

登録準備用の HyperVHostKeyInspection は、Microsoft Platform Crypto Provider と鍵名 Mitomein.HyperV.HostEvidence.v1 に固定します。任意の鍵名、別の provider、current-user scope、外部ハンドルを受け取れません。生成、Finalize、属性変更、削除、秘密鍵 export、署名の API 宣言も持ちません。公開点の符号化と SHA-256 は Windows 標準 API を使い、新しい暗号実装や Rust unsafe を追加しません。

鍵名の一致だけでは、専用鍵の正しい生成履歴を証明できません。将来の provisioner は、この名前が既に存在したら再利用・上書きせず停止する必要があります。運用鍵の生成とライフサイクルは将来のサービスの責務であり、試験スクリプトには追加しません。

## 実行主体と権限

machine-scope は対話ユーザーのプロファイルへの依存を避けるための選択です。全ユーザーが使えるという意味ではありません。鍵の DACL とサービスの実行トークンを別途限定します。

実際の読み取りは、呼び出し元のトークンで有効な専用 service SID を明示しない限り拒否します。SID は S-1-5-80 配下のサービス SID に限定し、その SID が WindowsPrincipal.IsInRole で確認できた場合だけ固定鍵を開きます。管理者、対話ユーザー、無効・deny-only の SID を代用しません。この検査だけでは、service SID の設定、ACL 全体の安全性、サービス実行ファイルの真正性を証明できません。

[初回セットアップ条件](HOST-SETUP.md)で固定サービス主体と候補の owner/DACL を定め、実鍵を使わない検査を用意しています。実際のサービス・service SID・鍵の DACL は未配備です。対話ユーザーの通常権限で machine key を読めることは前提にしません。本人が承認したサービスの所有主体と必要な読み取り権限が用意できるまで、実際の鍵を開く操作は進めません。拒否を理由に UAC、ACL、実行ポリシーや保護設定を変更する処理はありません。

## 鍵を開かない確認

Windows PowerShell 5.1 x64 の Add-Type と標準 .NET Framework だけを使い、SDK のインストールは不要です。SDK の ncrypt.h と tbs.h の ABI に対応する P/Invoke 宣言を C# に限定しています。WDAC、Constrained Language Mode、実行ポリシーで拒否された場合は止めます。

- powershell.exe -NoProfile -File .\scripts\hyperv-peer\inspect-host-key.ps1 -CompileOnly はコンパイルだけを行います。引数なしでもこの動作です。CNG、TBS、鍵、管理 API、ソケットにはアクセスしません。
- 同じスクリプトの -TestPublicData は、公開済みの P-256 基点を使って ECS1 blob からの公開点変換と指紋を検査します。null、長さの過不足、magic と座標長の不正、入力と出力の非共有も検査します。鍵や署名を生成せず、ネイティブ関数も呼びません。
- CompileOnly、TestPublicData、Inspect は排他的な parameter set です。実際の読み取りには -Inspect と -ExpectedServiceSid の両方が必要です。本人による別の許可なしに実行しません。これらの成功を鍵の存在や保護の確認と扱いません。

Linux では Windows PowerShell と C# コンパイラーがないため、この2モードの実行は未確認です。Windows 側の確認には対象コミット、転送ファイルの SHA-256、Windows build、PowerShell の版・bit 数、終了コードを記録します。実鍵の読み取りとは分けて実施します。

## 観測する値と保証の限界

| 出力 | 意味と限界 |
| --- | --- |
| PublicPointBase64 / PublicPointSha256 | ECS1 の72バイトから得た非圧縮 P-256 公開点65バイトと、その SHA-256 の小文字 hex。SPKI や JWK Thumbprint の指紋とは別形式。変換は blob の形式を確認するだけで、曲線上の点の検査や鍵所持確認ではない |
| ProviderImplementationFlags | provider の Impl Type DWORD。hardware bit の 1 は provider の申告で、対象鍵の物理 TPM 出自の独立証明ではない |
| KeyTypeFlags | Key Type DWORD。machine bit 0x20 がなければ読み取りを失敗させる |
| ExportPolicyFlags / KeyUsageFlags | 対象鍵の Export Policy と Key Usage の DWORD。将来の生成条件は export 不可の 0 と signing-only の 2。観測値に登録可の判定を付けない |
| OwnerAndDaclSddl | 同じ鍵の owner と DACL。読み取れなければ失敗し、権限を追加しない。service SID の包含や owner だけから、他主体の署名能力が排除されたとは判定しない |
| PcpTpm2Name | 同じ鍵ハンドルの PCP_TPM2BNAME を成功コードと base64 で記録。未対応や取得失敗はコードと null を残す。長さ34や Name の存在だけでは TPM の出自を証明できない |
| LocalTpmDeviceStatus / LocalTpmDevice | Tbsi_GetDeviceInfo のローカルな TPM version 情報。成功時の TpmVersion=2 は TPM 2.0 の申告。reserved フィールドは解釈しない。この装置情報と対象鍵の対応、物理 TPM と vTPM の区別は証明しない |

必須属性の失敗や不正な長さは、属性を観測できなかったものとして非ゼロ終了します。PCP Name と TBS の非成功はその項目を不明として出力し、ソフトウェア鍵や別 provider へ切り替えません。PCP_TPM2B_PUBLIC は既存の一時鍵で未対応だったため、成功を前提にしません。すべての属性が取得できても、結果は local-key-attributes-observed-only にとどまります。

公開鍵と属性は一つの開いた鍵ハンドルから取得し、finally で解放します。保存や通信は行わず、出力は標準出力の JSON だけです。これだけで、将来サービスが再オープンする鍵との一致や、生成後ずっと export 不可だったことは保証できません。実サービスは再起動時にも登録済み公開鍵との一致を確認する必要があります。

## 本人の別途承認後に必要な最小手順

1. 本人がサービスの所有主体、専用 service SID、配布物の保護、鍵の使用者と DACL を確定します。provisioner とサービスの権限を分け、試験プログラムには運用鍵の利用権限を与えません。共有アカウントやプロファイル鍵で代用しません。
2. 信頼する provisioner が、新規の固定名 machine key を Platform Crypto Provider に生成します。P-256、signing-only、export 不可を finalize 前に設定し、既存鍵は再利用・上書きしません。サービスが必要とする利用権限と属性・DACL の読み取り権限だけを与えます。実際の SDK API 対応、権限、TPM 2.0 と物理 TPM による保護は実機で確認し、不明なら進めません。
3. 生成した同じ鍵の公開鍵と属性を provisioner が確認し、サービス主体での inspector の観測と指紋を照合します。生成直後と再オープン後の対応を確認する責務は provisioner にあり、この inspector が生成履歴を補完することはありません。
4. 本人が信頼する Windows 上で確認した対象ホストと鍵の指紋を、登録要求とは独立した経路で Console の候補と照合します。指紋だけを根拠に TPM 保護済みとは扱いません。
5. 別の登録経路が、宛先・用途・ホスト・候補公開鍵・新鮮なチャレンジに束縛した所持証明を確認します。通常の観測署名や合成試験を登録チャレンジの代わりにしません。登録完了、失効、鍵交換、復旧の契約と実装はまだありません。

これは将来の実装に必要な手順であり、鍵生成や設定変更を今回承認・実施した記録ではありません。現行 MVP のログイン、Policy、Credential 経路には接続せず、ホスト登録だけで VM に権限を与えません。

## 将来の TPM 鍵証明との関係

独立した TPM key attestation を加える場合は、登録候補の public area と TPM Name を署名鍵の証明に結び付け、検証者の新鮮な nonce と信頼する AIK/EK の検証経路を定めます。物理 TPM を要求する以上、vTPM や任意の自己署名 AIK を同じ根拠として受け入れられません。証明が得られても、鍵使用を許されたホストサービスによる不正署名は防げません。

現段階では attestation の生成・検証 API、対応する鍵方式、証明書や EK の信頼設定、検証者は未選定です。名前や公開鍵指紋を将来の検証入力として照合できるよう区別しておき、CNG の自己申告を独立証明の形式に見せかけません。鍵証明と起動状態の PCR/Quote は異なるため、鍵証明の検討を理由に PCR 条件を追加しません。

## Microsoft の参照仕様

- [Key Storage Property Identifiers](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers) — Impl Type は provider、Export Policy・Key Usage・Key Type は鍵の属性。Security Descr は永続鍵のアクセス制御。
- [NCryptOpenKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenkey) — machine scope、silent、存在する鍵を開く契約。
- [NCryptGetProperty](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptgetproperty) — サイズ照会と属性取得、owner/DACL の取得フラグ。
- [Tbsi_GetDeviceInfo](https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsi_getdeviceinfo)・[TPM_DEVICE_INFO](https://learn.microsoft.com/en-us/windows/win32/api/tbs/ns-tbs-tpm_device_info) — TPM version のローカル照会。装置情報から対象鍵の出自を推定しない。
