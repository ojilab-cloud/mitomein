# ホスト鍵の検査と登録専用の署名器（未接続の試作）

[ホスト鍵の登録準備](../HOST-KEY.md) · [初回セットアップ条件](../HOST-SETUP.md) · [サービスの結合](../service-host/README.md) · [観測 payload](../service-wire/README.md) · [初回ホスト登録の署名](../service-enrollment/README.md)

[PlatformHostKey.cs](PlatformHostKey.cs) は、固定名の既存 machine 鍵を開いて検査し、同じハンドルで署名する共通部品です。使う署名器は二つです。[HostObservationSigner.cs](HostObservationSigner.cs) は検証済みのゲスト登録観測だけに、[HostRegistrationSigner.cs](../service-enrollment/HostRegistrationSigner.cs) は初回ホスト登録の challenge だけに署名します。

サービス本体のビルドには含めず、製品側のどのコードからも生成しません。鍵の作成、属性の変更、削除、秘密鍵の取り出しを行う API の宣言もありません。

## 入力

- 共通部品の署名の入口は、`GuestRegistrationObservation` と `HostRegistrationChallenge` を受け取る二つだけです。どちらの型も任意のバイト列からは作れません。ハッシュや payload を直接渡す入口はありません。どちらも、実行中のサービスだけが渡す [SigningWindow](../service-runtime/README.md#署名の時間制限) を必須とし、主体の確認から鍵ハンドルの解放までをその中で行います。
- 署名器の生成時に、本人が独立に確認した公開点の SHA-256 を小文字 hex で一つ受け取ります。信頼する設定から渡す値であり、鍵自身、ゲスト、challenge、応答から得た値を渡してはいけません。
- 鍵名、provider、専用アカウントは固定です。変更する引数はありません。

## 署名の条件

署名のたびに鍵を開き直し、次のすべてを確認できた場合だけ、確認に使ったものと同じ鍵ハンドルで署名します。取得できない値や想定外の値は拒否し、別の鍵や provider には切り替えません。条件の判定はこの部品だけにあり、二つの署名器で同じです。

| 対象 | 条件 |
| --- | --- |
| 実行主体 | [サービスの主体確認](../service-runtime/README.md#実行主体の確認)に合格する |
| provider | Microsoft Platform Crypto Provider で、Impl Type が hardware を示し、software を示さない |
| 鍵の属性 | Key Type が machine だけ、Export Policy が 0、Key Usage が署名だけの 2 |
| owner、group、DACL | [候補の構成](../HOST-SETUP.md#候補の鍵-owner-と-dacl)と完全に一致し、許可が専用 SID の一件だけ |
| TPM 2.0 | 鍵の PCP Name が SHA-256 形式の34バイトで、ローカル TPM の版が 2.0 |
| 公開鍵 | P-256 の公開点の SHA-256 が、登録済みの値と一致する |

署名後は、一致を確認した公開鍵を Windows の標準ソフトウェア provider に読み込み、署名を検証します。成功した64バイトの署名だけを返します。失敗時の例外は、拒否した段階だけを示し、鍵、SID、payload の値を含みません。

## 保証しないこと

- 属性は provider と OS の申告です。鍵がこの TPM で作られたこと、物理 TPM と vTPM の区別、過去に export 可能でなかったことは証明しません。
- TPM の版は装置の情報で、鍵ハンドルから取得した値ではありません。鍵ハンドルから得られる TPM 2.0 の手掛かりは PCP Name だけで、その Name と公開点の対応は確認できません。
- 確認と署名の間に、SYSTEM などの信頼する主体が DACL を変えた場合は検出しません。公開鍵は同じハンドルで固定されるため、別の鍵で署名することはありません。
- CNG の呼び出しは取り消せません。上限を過ぎると、遅れた署名を捨て、サービスがプロセスの終了を要求します。

## 合成検査

Linux で `tests/check.sh` に Mono 6.8 を展開したディレクトリを渡します。C コンパイラと OpenSSL の開発用ファイルも必要です。偽の CNG（`tests/fake-cng.c`）は、RFC 6979 に載る公開済みの例示鍵と OpenSSL で実際に P-256 署名を作ります。主体の確認は、署名器に差し替え口を作らず、検査時だけ別の `ServiceIdentity` をコンパイルして置き換えます。

確認する内容は次のとおりです。

- 二つの署名器が、正しい条件で、それぞれの payload を検証できる署名を返すこと
- 各条件の不一致、取得失敗、不正な長さで、二つの署名器が署名 API を呼ばずに同じ段階で拒否すること
- 別の鍵の署名、壊れた署名、短い署名、自己検証の失敗では、署名を返さないこと
- 成否によらずすべてのハンドルを解放し、固定した引数だけで CNG を呼ぶこと
- ホスト登録の報告が契約と一致し、署名の前後どちらで期限に達しても署名を返さないこと
- 署名 API が戻らないとき、停止要求の有無によらず二つの署名器で終了を要求し、遅れた署名と次の署名を拒否すること
- サービスの処理が終わった後の SigningWindow や null では、鍵を開かずに拒否すること
- 署名の入口、SigningWindow の公開メンバー、ネイティブ API の一覧が、決めたものから増えていないこと

2026-12-29 に Linux x64 と Mono 6.8.0.105 で全項目が成功しました。CI と `pnpm run check` には組み込んでいません。

## Windows 標準コンパイラでの確認

Windows 11 Pro で `f0caeb0` の署名器と依存部品の計8ファイルの SHA-256 を照合し、一般権限で .NET Framework 付属の x64 版 csc を使ってコンパイルしました。C# 5、x64、警告をエラーとする設定で終了値は 0、DLL の生成を確認しました。DLL は読み込まず、試験用のソースと作業先を含めて削除しました。鍵の照会や署名は行っていません。

## 未確認の範囲

Windows での実行と、実鍵・実 TPM での署名器の動作は未確認です。特に次の点は、別に承認した実機試験が必要です。

- GENERIC_READ だけの DACL で、専用サービスが属性の取得と署名の両方を行えるか
- 永続化後の鍵から読み戻した owner、group、DACL が、候補と完全に一致するか
- PCP が返す Impl Type、Key Type、PCP Name が、上の厳密な条件に合うか

合わない場合、署名器は拒否し続けます。実測値を見て本人が判断するまで条件を緩めません。
