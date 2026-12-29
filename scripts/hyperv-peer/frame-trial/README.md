# 一回限りの登録フレーム実機試験（ゲスト側）

[ゲスト側フレームの送受信](../guest-frame/README.md) · [ホスト側のフレーム](../service-transport/README.md) · [登録専用観測の payload](../service-wire/README.md)

[guest-trial.mjs](guest-trial.mjs) は、#98 の登録用フレームを実際の Hyper-V ソケットで一度だけ確かめるための、ゲスト側の試験プログラムです。登録はせず、製品からも呼び出しません。以前の port 50098 と 50099 の試験とは、値もコードも共用しません。

実通信を伴う `--send-once` はまだ実行していません。実行するのは、承認を受けた Windows 担当だけです。

## 流れ

1. ホスト側から別の SSH 経路で、challenge、期限、ホストの公開点を受け取ります。
2. 実際の CLI で一時鍵を作り、登録専用 PoP に署名します。
3. [guest_registration.py](../guest-frame/guest_registration.py) を変更せずに使い、PoP を一回送って観測を受け取ります。
4. 実際の Broker の照合部品 (#148) で、SSH で受け取った公開点と、このプログラムが持つ期待値に観測が一致するかを調べます。

Broker のデータベースはメモリー上の SQLite です。照合のために、合成した本人と親ホストの行だけを置きます。ゲスト登録、登録監査、Grant、発行の行がないことも確認します。照合部品がこのツリーにない間は、`17aeb05` の内容を Git から読みます。

## 引数と入力

| 引数 | 動作 |
| --- | --- |
| `--send-once <期待する VM ID>` | 一回だけ接続する。VM ID は小文字の D 形式 |
| `--offline-only` | 接続せずに、このゲストで部品がそろって動くかを調べる。標準入力は読まない |

port は 50101、origin は `https://broker.invalid`、親ホストは `trial-host-v1`、workload は `trial-workload-v1` に固定しています。変更する引数はありません。

`--send-once` は、標準入力から1行の JSON を読みます。

| 項目 | 条件 |
| --- | --- |
| `challenge` | 32 byte の正規の Base64url |
| `issuedAt`、`expiresAt` | Unix 秒の整数。差はちょうど240秒 |
| `publicPoint` | P-256 の非圧縮の公開点65 byte の正規の Base64url |

- 項目の順序は問いません。空白を含まない形式だけを受け付け、重複した項目、余分な項目、BOM は拒否します。行末は LF と CRLF のどちらでも、なくても構いません。
- 入力の終わりまで読むため、送る側は1行を書いた後に標準入力を閉じます。30秒以内に閉じなければ拒否します。
- ゲストの時計で発行時刻より前、または期限以後なら、接続せずに拒否します。

## 結果

標準出力に1行だけ書きます。成功の終了値は 0、拒否は 1 です。`connection=none` は接続を始めていないことを示します。`attempted` は送信処理を始めたことだけを示し、ホストに届いたかどうかは分かりません。

| `guestTrial=` の値 | 意味 |
| --- | --- |
| `matched` | 照合部品が観測を受理した |
| `offline-checks-passed` | 通信しない検査がすべて成功した |
| `refused:Arguments`、`Input`、`Clock` | 引数、入力、時刻が条件に合わない |
| `refused:Preparation`、`Key`、`Possession` | 部品の準備、一時鍵の作成、PoP の署名に失敗した |
| `refused:Transport-Connection`、`Transport-Closed`、`Transport-Malformed`、`Transport-Deadline`、`Transport-Local`、`Transport-Other` | 接続、応答前の切断、応答の形式、合計期限、ローカルのソケット、その他の失敗 |
| `refused:Match` | 署名、対象、PoP、時刻のどれかを照合部品が拒否した |
| `refused:Offline` | 通信しない検査が失敗した |
| `refused:Interrupted`、`Cleanup`、`Unexpected` | 中断、一時鍵の削除の失敗、その他 |

識別子、鍵、challenge、受信内容、子プロセスのエラー出力は表示しません。失敗しても再試行しません。もう一度試すには、新しい challenge と承認が必要です。

## 一時鍵と清掃

鍵の保存場所は `/dev/shm` の専用ディレクトリで、既存の鍵を指定する方法はありません。成功、失敗、SIGINT、SIGTERM、SIGHUP のどれでも、子プロセスの終了を待ってから削除します。SIGKILL や電源断では残る可能性があり、`/dev/shm` の内容が swap に書かれる可能性もあります。残った場合は `/dev/shm/mitomein-frame-trial-` で始まるディレクトリを削除します。

## 実行前の条件

- 対象のコミットをチェックアウトしたツリーで、依存関係の導入と `cargo build --locked -p mitomein` を済ませておきます。試験中にはビルドしません。照合部品を読むため、Git の履歴に `17aeb05` が必要です。
- Node.js は `.node-version` の版、Python 3 は `AF_VSOCK` に対応した版を使います。対話しない SSH では Node.js の版管理ツールが読み込まれないことがあるため、実行ファイルを絶対パスで指定します。
- 事前に同じ利用者、同じ SSH の条件で `--offline-only` が成功することを確かめます。
- ホストの時計がゲストより進んでいると、入力の時点か照合の時点で拒否します。条件を緩めないため、事前に時刻の同期を確かめます。発行時刻を過去にずらすと、入力の時点でずれを見つけられず、一回の接続を使ってしまいます。
- ホストは SSH で入力を送る前に待ち受けを始めます。接続から応答の終了までの上限は60秒で、期限までの残りがそれより短ければ、その残りを使います。

## 確認結果と未確認の範囲

2026-12-29 に Linux x64、Node.js 24.24.0 で、`unshare -Urn`（lo だけを有効化）と `CF_FETCH=false` を使って確認しました。

- `--offline-only` の54件が成功しました。実際の CLI、変更しない guest_registration.py、実際の照合部品をつなぎ、ソケットだけをローカルのソケットへ差し替えています。別の公開点、改変した署名と payload、別の対象、別の PoP、時刻の不整合、途中切断、余分な byte、期限切れ、中断を拒否し、毎回一時鍵が消えることも確認しました。
- `--send-once` は、guest_registration.py を起動しない代替の `python3` を使い、一回だけ起動すること、port が固定であること、エラー出力を表示しないこと、SIGTERM で清掃することだけを確認しました。

`AF_VSOCK` はネットワーク名前空間では分離されません。このため、隔離した環境でも `--send-once` に正しい入力を渡して検査してはいけません。

`--offline-only` のホスト役は検査用の JavaScript で、C# のサービスではありません。C# との形式の一致は [guest-frame の検査](../guest-frame/README.md#ローカル検査)によります。

## 実機での一回の照合

Windows 11 Pro と Hyper-V 上の Linux で、ホスト側 `1a9c344` とゲスト側 `a8ce28a` の入力を SHA-256 で照合し、試験を一回実施しました。ホストから SSH で challenge と一時公開点を渡し、ゲストは登録用の鍵を一時生成して PoP を作りました。ホストは AF_HYPERV の接続元 VM と WMI で見た稼働状態を照合し、無名の一時 PCP 鍵で観測に署名しました。

ホストは `Answered`、ゲストは `matched` で、双方の終了値は 0 でした。試験用のサービス GUID を撤去して不在を確認し、両端の試験ファイルを削除しました。この試験は終了しています。再接続しません。

照合したのはゲスト内の試験用登録です。製品への登録、専用 Windows サービスの権限、運用鍵、物理 TPM の出自は確認していません。時計のずれに対する実機での挙動も未確認です。
