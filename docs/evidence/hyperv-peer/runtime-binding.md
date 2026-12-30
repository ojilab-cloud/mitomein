# 利用時のホスト証言の署名対象の検査記録

[署名対象を作る部品の検証項目](../../verification/hyperv-peer/runtime-binding.html)に対する実行結果である。VM、接続、稼働世代、時計の入力はすべて合成である。どの検査も CI と `pnpm run check` には組み込んでいない。

## service-binding の合成検査

2026-12-29 に `66f63d1` へ追加した変更を Linux x64、Node.js 24.24.0、Mono 6.8 で検査し、成功した。

## service-binding の Windows での合成入力

Windows 11 Pro で本体と検査ドライバーのソースを照合し、標準の C# コンパイラーで DLL と EXE をビルドした。非昇格の一つのプロセスに、Windows 側で独立に用意した合成入力 32 件を渡した。

- 正常 2 件は、payload 全体と期限が期待どおりだった。
- 拒否 30 件は、拒否理由が期待どおりだった。6 か所での世代変更、旧接続の待ち行列、稼働照会の失敗を含む。
- 全件で処理順が一致した。

未確認の範囲：

- 元の記録は、対象のコミットと実行日を示していない。記録を追加したのは 2026-12-29 である。
- Linux 側の Broker 結合検査は Windows で実行していない。
- [検証項目の未確認の範囲](../../verification/hyperv-peer/runtime-binding.html#binding-check)は、この記録の後も未確認のままである。
