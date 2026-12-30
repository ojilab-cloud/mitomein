# 登録フレーム実機試験の記録

[ゲスト側試験プログラムの入出力](../../contracts/hyperv-peer/index.html#frame-trial-guest)と[登録フレーム v1](../../contracts/hyperv-peer/registration-frame.html#frame-v1)に対する観測記録である。port は 50101 で、port 50098 と 50099 の試験とは値もコードも共用しない。

## 通信しない検査

| 項目 | 内容 |
| --- | --- |
| 実施日 | 2026-12-29 |
| 環境 | Linux x64、Node.js 24.24.0。`unshare -Urn`（lo だけを有効化）と `CF_FETCH=false` を使用 |

- `--offline-only` の 54 件が成功した。実際の CLI、変更しない [guest_registration.py](../../../scripts/hyperv-peer/guest-frame/guest_registration.py)、実際の照合部品をつなぎ、ソケットだけをローカルのソケットへ差し替えた。
- 別の公開点、改変した署名と payload、別の対象、別の PoP、時刻の不整合、途中切断、余分な byte、期限切れ、中断を拒否した。毎回一時鍵が消えることも確認した。
- `--send-once` は、guest_registration.py を起動しない代替の `python3` を使った。一回だけ起動すること、port が固定であること、エラー出力を表示しないこと、SIGTERM で清掃することだけを確認した。

未確認の範囲：`--offline-only` のホスト役は検査用の JavaScript で、C# のサービスではない。C# との形式の一致は[ゲスト側フレームの結合検査](../../verification/hyperv-peer/host-service.html#guest-frame-check)による。

## 実機での一回の照合

| 項目 | 内容 |
| --- | --- |
| 対象 | ホスト側 `1a9c344`、ゲスト側 `a8ce28a`。入力を SHA-256 で照合した |
| 環境 | Windows 11 Pro と Hyper-V 上の Linux |
| 回数 | 一回。再接続しない |

- ホストから SSH で challenge と一時公開点を渡した。ゲストは登録用の鍵を一時生成して PoP を作った。
- ホストは AF_HYPERV の接続元 VM と WMI で見た稼働状態を照合し、無名の一時 PCP 鍵で観測に署名した。
- ホストは `Answered`、ゲストは `matched` で、双方の終了値は 0 だった。
- 試験用のサービス GUID を撤去して不在を確認し、両端の試験ファイルを削除した。

未確認の範囲：照合したのはゲスト内の試験用登録である。製品への登録、専用 Windows サービスの権限、運用鍵、物理 TPM の出自は確認していない。時計のずれに対する実機での挙動も未確認である。

原文との差：HEAD の README 冒頭は「実通信を伴う `--send-once` はまだ実行していない」と記し、同じ文書の末尾にこの実施記録がある。実施記録を現在の状態として扱う。
