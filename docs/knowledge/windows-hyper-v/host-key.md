# ホスト鍵の署名、出自、アクセス制御

[判断したいことから探す](README.md) · [接続元の VM](vm.md) · [ログオンと本人確認](logon.md) · [専用サービス](service.md)

署名が正しいこと、鍵が物理 TPM で保護されていること、専用サービスだけが鍵を使えることは、別々に確かめる。根拠の種別は[項目の読み方](README.md#項目の読み方)のとおりである。

<a id="tpm-01"></a>

## TPM-01 公開点と署名の検証

**判断**：独立した経路で確認した公開点を使い、受信したバイト列に対する署名を検証できれば、その公開点に対応する秘密鍵で本文に署名したと判断できる。応答に含まれる公開鍵をそのまま使うと、誰が作った鍵でも検証に成功するため、出所の確認にならない。

形式を取り違えると、正しい鍵や署名も拒否される。Windows の CNG と Web Crypto の間では、次の形式を使う。

| 対象 | 形式 |
| --- | --- |
| CNG の公開鍵 | `ECS1` で始まる72バイト。先頭8バイトがヘッダーで、残りは32バイトずつの X と Y。`ECK1` は ECDH 用の別形式 |
| 検証に渡す公開点 | X と Y の前に `0x04` を付けた65バイトの非圧縮点 |
| 指紋 | 上の65バイトの SHA-256。小文字の16進64桁。SPKI の指紋や JWK Thumbprint とは一致しない |
| 署名 | P-256 ECDSA/SHA-256。r と s をつないだ P1363 形式の64バイト |

| 観点 | 内容 |
| --- | --- |
| 適用条件 | 公開点か指紋を署名とは別の経路で得ている。用途、宛先、challenge、期限も署名対象に含め、検証時に照合する |
| 限界 | 鍵の保管場所、署名したプロセス、本文に書かれた観測の正しさは示さない |
| 判定できない場合 | 長さ、形式、指紋のどれかが合わなければ拒否する。本文を組み立て直して検証したり、別の形式を順に試したりしない |

### 誤りやすい推論

- 「公開点へ変換できたので、有効な公開鍵である」とは言えない。変換で調べるのは入れ物の形式だけである。曲線上の点かどうかは、検証側での鍵の取り込みに任せている。
- 「JSON の内容が同じなら、組み立て直しても検証できる」とは言えない。署名の対象は値ではなくバイト列である。

### 根拠

- 実機：Windows で作った64バイトの署名を Node.js とローカルの workerd で検証し、本文の改変を拒否した（[署名形式の記録](../../evidence/hyperv/host-guest-authentication.md#tpm-保護鍵署名形式サービスの権限)）。
- 設計：指紋の計算と署名対象は[ホスト登録の契約](../../contracts/hyperv/index.html#host-registration-payload)、変換の限界は[観測する値](../../contracts/hyperv-peer/host-key.html#inspection-output)で定めている。

<a id="tpm-02"></a>

## TPM-02 鍵の出自と物理 TPM

**判断**：Windows の鍵プロバイダーが返す属性は、信頼するホストによるローカルな申告として扱う。遠隔の検証者は、署名とこれらの属性から、鍵が物理 TPM で保護されていることを独立に確認できない。属性の報告もホストが作る本文であり、署名しても申告の出所が変わらないためである。

| ローカルで得られる値 | その値だけでは分からないこと |
| --- | --- |
| プロバイダーの hardware 属性 | 対象の鍵の出自。属性は鍵ではなくプロバイダーのもの |
| 鍵の `PCP_TPM2BNAME` | 物理 TPM と vTPM の区別、公開点との対応 |
| OS が返す TPM の版 | 対象の鍵との対応。値は装置の情報 |
| 現在の Export Policy が 0 | 作成後ずっとエクスポート不可だったこと |

| 観点 | 内容 |
| --- | --- |
| 適用条件 | Windows OS とホストのサービスを信頼する。本人が物理ホストで保護報告を確認し、公開鍵の指紋を Console の候補と全桁照合する |
| 限界 | Broker は物理 TPM による保護を独立に証明しない。侵害されたホストが正規の鍵で署名することも防げない |
| 判定できない場合 | 必須の属性を取得できなければ登録しない。ソフトウェア鍵や別のプロバイダーで代用しない |

### 誤りやすい推論

- 「ゲストに TPM デバイスが見えないので、ホストにも TPM がない」とは言えない。ゲストのデバイス一覧から、ホストの構成は判断できない。
- 「指紋が一致したので、TPM で保護されている」とは言えない。指紋の照合で確かめるのは鍵の同一性である。保護の確認は、本人が別に行う。
- 「TPM の鍵による署名なので、起動状態も正常である」とは言えない。鍵の保護と、起動時の測定値の証明は別物である。後者は初期の認証条件に含めていない。

### 根拠

- 実機：一時鍵で hardware、エクスポート不可、署名用途の属性と `PCP_TPM2BNAME` を取得した。`PCP_TPM2B_PUBLIC` は `NTE_NOT_SUPPORTED` だった（[属性の記録](../../evidence/hyperv/host-guest-authentication.md#tpm-保護鍵署名形式サービスの権限)）。運用鍵では確認していない。
- 設計：[ホストを信頼する範囲](../../architecture/workload-identity/index.html#hyperv-trust-scope)、[登録時の本人確認](../../requirements/hyperv/index.html#host-registration-confirmation)、[独立した鍵証明を加える場合の条件](../../requirements/hyperv-peer/index.html#tpm-key-attestation)を分けている。
- 合成：保護報告の形式と登録処理は、偽の CNG とローカルの Broker で[照合した](../../evidence/hyperv-peer/host-service.md#service-enrollment-の合成検査)。

<a id="tpm-03"></a>

## TPM-03 鍵のアクセス制御

**判断**：専用サービスだけが鍵を使えると判断するには、保存後の鍵を開き直してアクセス制御を確認し、専用サービスで使えることと、ほかの主体で拒否されることを両方確かめる必要がある。現在確認できているのは、保存前の設定までである。

| 段階 | 確認できたこと | 残る確認 |
| --- | --- | --- |
| 設定の組み立て | 専用サービスの SID 一件だけに `GENERIC_READ` を許可する記述子を作り、照合できた | サービスが実際に使えること |
| 保存前の鍵 | 昇格したプロセスから設定でき、同じハンドルで読み戻した内容が一致した | 最初の保存と同時に保護が成立すること |
| 保存後の鍵 | [試験鍵の再オープン](../../evidence/hyperv-peer/key-owner.md#新規試験鍵の保存と署名)で SYSTEM 所有と専用 SID への許可一件を確認した。アクセスマスクと DACL のフラグは作成時の指定と異なった | 作成時と同じ公開鍵であること |
| 専用サービスからの利用 | 一時サービスが試験鍵の属性を取得して署名し、公開鍵で検証できた | 運用サービスで登録用のチャレンジに署名できること |
| ほかの主体の拒否 | なし | 対話ユーザーのプロセスから署名できないこと |

| 観点 | 内容 |
| --- | --- |
| 適用条件 | 固定名の machine 鍵を使い、所有者とグループを SYSTEM、許可を専用サービスの SID 一件に限定する構成 |
| 限界 | SYSTEM と管理者による権限の回復は防げない。作成時に得たハンドルは、後からアクセス制御を変えても使える |
| 判定できない場合 | 運用鍵として使わない。既定の権限で保存してから絞る手順や、許可の追加では代替しない |

### 誤りやすい推論

- 「machine 鍵なので、全ユーザーが使える」とも「専用サービスだけが使える」とも言えない。machine はユーザーのプロファイルに依存しない保存範囲を表し、使える主体は別に設定したアクセス制御で決まる。
- 「専用サービスからプロバイダーを開けたので、`GENERIC_READ` で署名できる」とは言えない。プロバイダーへの到達では、永続鍵のアクセス制御が評価されないためである。
- 「ハンドルを解放したので、鍵は残っていない」とは言えない。解放と削除は別の操作である。保存前の試験でも、名前や資源が残ったかどうかは調べていない。
- 「同じ名前の鍵があるので、想定した手順で作られた鍵である」とも言えない。名前は作成履歴を示さないため、新規作成時に同名の鍵があれば再利用せずに止める。

### 根拠

- 実機：build 26300 の `45d8b26` で、保存前の鍵への設定と読み戻しに[成功した](../../evidence/hyperv-peer/pre-finalize.md)。鍵の保存、開き直し、署名はしていない。
- 実機：別の試験では、管理プログラムによる鍵操作で[所有者エラーを記録した](../../evidence/hyperv-peer/key-owner.md)。
- 設計：[候補の所有者とアクセス制御](../../requirements/hyperv-peer/index.html#candidate-key-acl)と、[署名のたびに確認する条件](../../contracts/hyperv-peer/host-service.html#signing-conditions)を定めている。
- 合成：条件が一つでも合わなければ署名しないことを、偽の CNG で[確認した](../../evidence/hyperv-peer/host-service.md#service-signer-の合成検査)。

### 保存後のアクセスマスクと継承フラグ

[汎用アクセス権](https://learn.microsoft.com/en-us/windows/win32/secauthz/generic-access-rights)の `GENERIC_READ` は `0x80000000` で、対応する具体的な権限は対象の種類によって異なる。[ファイルの権限](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights)で `FILE_GENERIC_READ` を構成するビットの和は、試験で読み戻した `0x00120089` と一致する。数値の一致だけでは、PCP がファイルと同じ規則を使うとは言えない。

[セキュリティ記述子の制御フラグ](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-control)の `SE_DACL_AUTO_INHERITED` は自動継承をサポートする DACL を示し、`SE_DACL_PROTECTED` は継承による DACL の変更を防ぐ。各 ACE が継承されたかどうかは別に [ACE_HEADER](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-ace_header) の `INHERITED_ACE` で区別する。試験では両方の DACL フラグが立ち、唯一の ACE に継承フラグはなかった。

[鍵のセキュリティ記述子の仕様](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers#ncrypt_security_descr_property)と `NCryptSetProperty` の説明には、PCP がこのマスクとフラグの組を返す条件や変換の時点は明記されていない。これは `sign-11` で読み戻した結果であり、保存媒体上の形式を直接観測したものではない。

### 所有者の指定と保存

昇格した管理者が自分で所有権を取得することと、SYSTEM を所有者に指定することは別の操作である。[Microsoft の解説](https://devblogs.microsoft.com/oldnewthing/20050818-09/?p=34533)では、`SeTakeOwnershipPrivilege` で取得できる所有権と、他者を所有者に指定するための `SeRestorePrivilege` を区別している。[特権の一覧](https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants)によれば、後者はファイルのアクセス制御を越える書き込みも許す。鍵の所有者指定だけに限定された特権ではない。

[AdjustTokenPrivileges](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges) はトークンにない特権を追加できない。戻り値が非ゼロでも `ERROR_NOT_ALL_ASSIGNED` なら要求した特権をすべて変更できていない。特権を保有していること、有効であること、鍵プロバイダーが指定を受理することは、それぞれ別に確認する必要がある。

[NCryptSetProperty](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsetproperty) は所有者などの設定方法を定め、[NCryptFinalizeKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptfinalizekey) は鍵の作成を完了する。どちらの説明も、Platform Crypto Provider がどの時点で所有者の妥当性を検査するかは定めていない。保存前の読み戻しだけでは、最初の保存時から保護されるとは言えない。

2026-12-30 に上記の公開資料と [Windows SDK の再構成ヘッダー](https://github.com/microsoft/win32metadata/tree/5a6e088a7e520ebb6688e2fb98dddd1e293c52fc/generation/WinSDK)の `ncrypt.h`、`ncrypt_provider.h` を調べた範囲では、Crypto-NCrypt のイベント ID 1 の `OperationType` と API 名の対応は確認できなかった。アルゴリズムの用途を示すフラグや関数表の順番から、操作番号 11 の意味は決められない。
