# 実認証器による WebAuthn の一回限りの試験

[登録の保存と鍵解決の試作](../../docs/extensions/webauthn-registration.md) · [鮮度判定の契約](../../docs/extensions/authentication-freshness.md)

#187 の試験です。Windows のブラウザーと Windows Hello で試験用の登録を一つだけ作り、その登録で一度だけ本人確認をします。応答は、[仮想認証器の検査](../check-webauthn-uv.mjs)と共通の[検証コード](../lib/webauthn-assertion.mjs)で確かめます。Broker、D1、本番の origin には接続しません。

**実機ではまだ実行していません。** 確認できているのは、Linux での合成検査だけです。

## 構成

| 場所 | 部品 | 役割 |
| --- | --- | --- |
| Linux VM | [trial.mjs](trial.mjs) | 127.0.0.1 のポート 18187 だけで待ち受け、challenge の発行と検証を一回だけ行う。ファイルは書かない |
| Windows | 既存の ssh.exe | Windows の 127.0.0.1:18187 を VM の同じポートに転送する |
| Windows | 標準配置の Chrome | 使い捨ての空プロファイルの通常ウィンドウで、画面のボタンを二回押す |
| Windows | [TrialPasskey.cs](TrialPasskey.cs) | 試験用の登録だけを一覧にし、指定した一件を削除する。標準の csc でビルドする |

origin は `http://mitomein-187-trial.localhost:18187`、RP ID は `mitomein-187-trial.localhost` です。`.localhost` の名前は、ブラウザー自身がループバックとして扱います。この RP ID はほかの用途に使いません。登録の置換は RP ID と user.id の組が一致したときに起こりますが、user.id も起動ごとの乱数なので、既存のパスキーは置き換わりません。確認で候補にするのも、今回作った credential ID だけです。仕様が明記するのは `localhost` だけなので、対応しないブラウザーは登録を作る前にエラーを返します。

## discoverable な登録を一件だけ作る

登録には `residentKey: required` を指定します。非 discoverable な鍵は、端末に残っていても一覧に出ない可能性があり、その場合は対象を確かめて削除できないからです。ブラウザーが `credProps.rk` を true と返さなければ、`notDiscoverable` として確認に進まず終了します。このときも鍵は作られているので、後片付けが必要です。

**現在は実機での登録を保留しています。** [Windows の一覧 API](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthngetplatformcredentiallist) で作成前に空の一覧を取得できても、これから作る登録が一覧に出るか、一般権限で削除できるかは分かりません。[削除可否の属性](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_credential_details)を確認できるのは登録後です。残存しないことが必要な環境では、以下の手順で登録を始めないでください。

登録も確認も、画面が要求してから2分で中断します。残り3分を切ったサーバーは、どちらも新しく始めません。そのため、中断と結果の送信はサーバーの期限より先に終わります。ただし、ブラウザーの停止や Windows のスリープで中断が遅れることがあり、中断を Windows Hello がいつ処理し終えるかも分かりません。そこで後片付けでは、必ずブラウザーを閉じてから一覧を取ります。

## 実施前の条件

一つでも満たさなければ、登録を作らずに中止します。

1. 対象の Windows 利用者に、使える Windows Hello が既に設定されている。この試験のために PIN や生体情報を設定、変更しない。
2. 一般権限のプロセスで `TrialPasskey.exe --list` が `count=0` を返す。一覧の API を呼べることは分かるが、登録がある場合の読み取りと削除は、この時点では確かめられない。
3. Windows のポート 18187 が、IPv4 と IPv6 のどちらでも使われていない。
4. 既存の SSH 接続先と鍵で転送できる。SSH の設定、鍵、ファイアウォールは変えない。
5. 試験が終わるまで VM と SSH が止まらない。

実行ポリシー、WDAC などに拒否されたら、保護を緩めずに中止します。

## 手順

VM 側は担当者、Windows 側の画面操作は本人が行います。

1. Windows の作業用フォルダーに TrialPasskey.cs だけを置き、SHA-256 を照合する。標準の Framework64 の csc で、x64、警告をエラー扱いにしてビルドし、`--list` で上の条件 2 を確かめる。
2. VM で、Node.js 24.24.0 を使い `node scripts/webauthn-uv-trial/trial.mjs --real-device-once` を一般利用者として起動する。`open=` の URL は起動ごとに変わり、10分で失効する。
3. Windows で `ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18187:127.0.0.1:18187 <既存の接続先>` を実行する。
4. Chrome を `--user-data-dir=<新規の空フォルダー> --no-first-run --no-default-browser-check <URL>` で起動する。シークレットウィンドウとゲストモードは使わない。InPrivate 相当の状態で作った登録が一覧に出るかを確かめられないため。Chrome を使えなければ中止する。
5. ボタン 1 を押し、保存先が Windows Hello であることを見てから本人確認をする。スマートフォン、1Password、同期される保存先を求められたらキャンセルする。
6. ボタン 2 を押し、もう一度本人確認をする。
7. VM の出力を記録する。登録を要求した時点で `creating user=`、credential ID を受け取った時点で `created=` が出る。成功なら `result` が `verified`、終了値が 0 になる。
8. 成否によらず、次の後片付けをする。

途中で止まっても再実行しません。同じ起動で二つ目の登録は作れません。新しく起動し直せるのは、次のどちらかを満たし、本人が改めて同意した場合だけです。`count=0` だけを根拠に起動し直しません。

- 前回の `cleanup` が `nothing-created` である。
- 前回の登録を後片付けの手順で特定し、`trialPasskey=deleted` を確認した。

## 後片付け

成否によらず、この順に行います。VM の出力が途中で切れた場合も、`creating user=` が出ていれば `cleanup` を `unknown` として扱います。

1. 画面に credential ID が出ていれば控える。Windows Hello の画面が残っていればキャンセルする。
2. 今回起動した Chrome をすべて閉じ、そのプロセスと Windows Hello の画面が残っていないことを確かめる。これより前の一覧は、後片付けの根拠にしない。
3. `TrialPasskey.exe --list` を実行する。登録が一件で、`user` が VM の `creating user=` と一致することを確かめる。credential ID が分かっていれば `id` も照合する。
4. すべて一致したら `TrialPasskey.exe --delete <一覧の id> <作成前に控えた user>` を実行する。user は一覧から転記しない。ツールはこの RP ID の登録を再取得し、一件だけで ID と user の両方が一致し、削除可能な場合にだけ削除する。削除後は一覧が空になったことまで確認する。
5. ssh を閉じ、今回作った空フォルダーと作業用フォルダーだけを削除する。

| 状況 | 扱い |
| --- | --- |
| `cleanup` が `delete-created` なのに `count=0` | 鍵は作られている。削除済みとは判断せず、再実行もしない。credential ID と user を控え、本人に相談する |
| `cleanup` が `unknown` で `count=0` | 鍵がないとは断定しない。再実行せず、本人に相談する |
| 二件以上、ID や user の不一致、削除の失敗 | 何も追加で削除しない。Windows の設定のパスキー一覧で、RP 名を本人が確認する |
| 結果の `reason` が `synced` | バックアップ可能またはバックアップ済みのフラグがある。別端末への同期は断定できない。追加操作を止め、表示名だけで削除対象を決めない |

certutil による鍵の削除、Windows Hello のリセット、PIN の再設定は、既存の鍵に影響するため使いません。Windows のイベントログには RP ID などの記録が残る可能性がありますが、消去しません。

## 結果の見方

| 項目 | 内容 |
| --- | --- |
| `result` / `step` / `reason` | 結果と、止まった段階、理由。`verified` 以外は未確認として扱う |
| `algorithm` | -7 は ES256、-257 は RS256 |
| `flags` / `assertionFlags` | 登録時と確認時の authenticator data のフラグ。検証で UP と UV を必須にしている |
| `aaguid` | 認証器の種類の申告。attestation を検証しないため証拠にはならない |
| `refusals` | 拒否を確認した件数。期待値は 12 |
| `user` | 今回の登録に付けた user.id。credential ID を受け取れなかった鍵の特定にも使う |
| `cleanup` | `nothing-created` は登録の要求をブラウザーに渡していない。`delete-created` は `credentialId` の鍵を削除する。`unknown` は要求を渡したが、鍵ができたか分からない |

登録の公開鍵は、P-256 と、2048 ビットで公開指数が3バイトの RSA だけを受け付けます。それ以外は、鍵ができた後に `publicKey` で拒否するため、後片付けが必要です。

登録では type、challenge、origin、RP ID、UP、UV、credential ID、公開鍵を照合します。確認では、本物の応答をそのまま受理できること、別の challenge、origin、RP ID、credential で拒否すること、署名後の改変を拒否すること、同じ応答が一回しか受理されないことを確かめます。UP と UV を欠く例は、本物の応答のビットを落として作ります。認証器が UV なしで署名した応答ではありません。

## 合成検査

- trial.mjs は、`scripts/loopback-only.sh` の中で `tests/check.mjs` を実行して検査します。実 Chrome と仮想認証器を使い、両方の署名方式、再読み込み、認証器なし、同期可能な鍵、discoverable と報告されない鍵、本人確認の失敗、別の Host・Origin・順序、時間切れを確かめます。応答待ちの登録が中断され、その後の操作でも鍵ができないことと、遅れて届いた要求では登録を始めないことも確かめます。別の RP と、同じ RP の別の利用者の鍵を先に入れておき、どの場合も変わらないことを照合します。仮想認証器の中断は、Windows Hello の中断の証拠にはなりません。
- TrialPasskey.cs は、`tests/check-passkey.sh <Mono の展開先> <webauthn.h>` で検査します。偽の webauthn.dll を Microsoft の[公開ヘッダー](https://raw.githubusercontent.com/microsoft/webauthn/master/webauthn.h)でコンパイルし、関数の宣言と x64 の構造体の配置を C# 側と照合します。ヘッダーはリポジトリに含めず、API version 9 を定義する版の SHA-256 をスクリプトで固定しています。

ヘッダーから確認できたのは、次の範囲です。

| 項目 | 根拠と限界 |
| --- | --- |
| 必要な API version | 一覧、解放、削除の三関数は version 4 で追加された |
| 構造体 | 一覧の options は version 1。details は version 4 まで末尾への追加だけなので、読む範囲の配置は変わらない |
| 空の一覧 | `NTE_NOT_FOUND` を返すと書かれている。その数値 0x80090011 はこのヘッダーにはない |
| 分からないこと | 一覧に出る登録の範囲、`bRemovable` と削除に必要な権限の詳しい意味、InPrivate の指定が一覧に与える影響、実際の Windows の応答 |

2026-12-29 に Linux x64、Node.js 24.24.0、Chrome 159.0.8154.58、Mono 6.8.0.105 で成功しました。`pnpm run check` には含めていません。

## 成功しても分からないこと

- 鍵が TPM で保護されていること、応答した人が登録済みの Human 本人であること。
- PIN、顔、指紋のどれを使ったか。
- 別の PC、ブラウザー、版、外付けの認証器での動作。
- HTTPS の本番 origin での動作と、Broker の登録、UV、発行への接続。
