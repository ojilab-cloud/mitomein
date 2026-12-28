# 初回ホスト登録専用の署名（未接続の試作）

[登録の契約](../../../docs/extensions/hyperv-registration.md#console-本人による登録と解除) · [ホスト鍵の登録準備](../HOST-KEY.md) · [初回セットアップ条件](../HOST-SETUP.md) · [共通の鍵検査と署名](../service-signer/README.md)

本人が Console でホストを登録するときだけ使う署名対象と署名器です。契約の正本は Broker の[登録検証](../../../apps/broker/src/domain/hyperv-registration.ts)と [Console 用 handler](../../../apps/broker/src/http/console-hyperv-hosts.ts)です。サービス本体のビルドには含めず、製品側のどのコードからも生成しません。実行入口、設定の読み込み、鍵の作成もありません。

- [HostRegistrationPayload.cs](HostRegistrationPayload.cs) は、challenge の検査と署名対象の組み立てを行います。
- [HostRegistrationSigner.cs](HostRegistrationSigner.cs) は、challenge の JSON を受け取り、本人が Console に貼り付ける packet の JSON を返します。

## 入力と確認

| 入力 | 出所 | 確認 |
| --- | --- | --- |
| Broker origin | 本人が構成時に固定した値 | 正規の HTTPS origin だけを受理する。challenge から採用しない |
| 公開点の指紋 | 本人が、この署名とは別の経路で確認した値 | 開いた鍵の公開点と一致しなければ署名しない。鍵自身、challenge、Console から得た値を渡してはいけない |
| challenge | 本人が Console から手動で転送する JSON | Console が表示する表記だけを受理する。origin の完全一致、正規表記の32バイト、最大300秒の期限を要求する |
| 時計 | ホストの Unix 秒 | 署名の直前と直後に読み、発行前と期限到達後を拒否する。署名中に期限へ達した場合、できた署名は捨てる |

任意のバイト列、ハッシュ、保護報告、確認済みのフラグを受け取る引数はありません。例外は拒否した段階だけを示し、challenge、鍵、SID の値を含みません。

## 保護報告の出所

保護報告と公開点は、[PlatformHostKey](../service-signer/PlatformHostKey.cs) が鍵を開き、[すべての条件](../service-signer/README.md#署名の条件)を確認した後にだけ得られます。署名対象はこの型からしか作れず、同じハンドルでそのまま署名します。別に読み取った属性や、呼び出し側の申告を報告に入れる経路はありません。

報告の各項目の出所は次のとおりです。

| 報告の位置 | 出所 |
| --- | --- |
| 1、2 | 鍵を開くために使った provider の名前と、その provider ハンドルの Impl Type |
| 3 | TBS が返すローカル装置の TPM の版。鍵ハンドルの属性ではなく、鍵との対応も確認できない |
| 4〜8 | 署名に使う鍵ハンドルの PCP Name、Key Type、Export Policy、Key Usage、owner・group・DACL |

## ゲスト観測の署名との分離

二つの署名器は、鍵の検査と署名の処理を共用しますが、受け取る型と用途文字列が別です。ゲスト用はゲスト観測の型だけを、ホスト用は登録の challenge だけを受け取ります。登録ワーカーが受け取る署名処理の型にはゲスト用だけが合うため、ホスト登録用の署名器をワーカーに渡すことはできません。

## ローカル検査

鍵の条件、時刻、公開 API の一覧は、[共通の合成 CNG 検査](../service-signer/README.md#合成検査)で確認します。Broker との照合は、依存関係を導入したリポジトリのルートで `node scripts/hyperv-peer/service-enrollment/tests/check.mjs --mono-root <Mono の展開先>` を実行します。Linux、展開済みの Mono 6.8、C コンパイラ、OpenSSL の開発用ファイルが必要です。外部とは通信せず、ローカル D1 が loopback だけで待ち受けます。Miniflare が既定で行う接続情報の取得と保存も無効にしています。どちらも `pnpm run check` には含めていません。

この検査は、偽の CNG の上で実際の署名器を動かし、返った packet をそのまま Console の packet 読み取り、Broker の router、登録検証、全 migration を適用したローカル D1 に渡します。鍵は RFC 6979 に載る公開済みの例示鍵です。

2026-12-29 に Linux x64、Node.js 24.24.0、Mono 6.8.0.105 で成功しました。

- 署名器が返した packet から、Console は確認済みの指紋と同じ値を計算し、Broker は期限の1秒前に登録しました。
- 用途の違い2件、別の origin、別の指紋、別の鍵による署名、期限ちょうどの提出を、Broker はそれぞれ拒否しました。いずれも正規の packet から一項目だけを変え、challenge が未使用の状態で確認しました。登録後の再送も拒否しました。
- 署名器は、構成、challenge、時計、確認済みの指紋の不備22件を、想定した段階で拒否しました。

初回検査では Miniflare が接続情報を外部から取得していました。取得を無効にした後、ループバック以外の通信を遮断した環境でも登録と拒否の検査に成功しました。

## Windows 標準コンパイラでの結合確認

先行版 `e05d0fc` では、ホスト初回登録用の署名対象生成、ゲスト登録用の署名器、時間監視を含む15ファイルの SHA-256 を照合しました。Windows 11 Pro の一般権限で標準の x64 版 csc を使い、C# 5、警告をエラーとする設定で `/unsafe` なしでコンパイルしました。終了値は 0 で、生成した DLL は読み込まず、試験用ソースと作業先を含めて削除しました。

Windows 11 Pro で `af33317` の初回登録用署名器と共通の鍵検査を含む計17ファイルの SHA-256 を照合しました。一般権限で .NET Framework 付属の x64 版 csc を使い、C# 5、x64、警告をエラーとする設定で `/unsafe` なしでコンパイルしました。終了値は 0 で、DLL の生成を確認しました。DLL は読み込まず、試験用のソースと作業先を含めて削除しました。

## 未確認の範囲

- Windows での実行、実鍵、実 TPM での属性の取得と署名は確認していません。[共通部品の未確認事項](../service-signer/README.md#未確認の範囲)がそのまま当てはまります。
- 保護報告は Windows の申告です。物理 TPM と vTPM は区別できません。物理ホストでの本人確認は別に必要です。
- 公開点が曲線上にあることは C# では明示的に検査しません。署名の自己検証と Broker での鍵の取り込みに任せます。
- 署名には、実行中のサービスだけが渡す [SigningWindow](../service-runtime/README.md#署名の時間制限) が必要です。challenge をサービスへ渡す経路と呼び出せる主体は未決で、本人の判断が必要です。
- 上記の Windows でのコンパイルは、SigningWindow を必須にする前のソースの結果です。変更後は Mono だけで確認しました。
- ホストと Broker の時計のずれ、本人による転送と指紋の照合、リモート D1、本番の Broker は確認していません。ホストの時計が発行時刻より遅れている間は拒否します。
