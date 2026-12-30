# Hyper-V 登録と直接 IAT 発行のローカル結合検査の記録

対象の版と環境ごとに、ローカルで実行した結合検査の結果を記録する。検査が確かめる内容は[登録の検査](../../verification/hyperv/index.html)と[試作の検査](../../verification/hyperv/direct-iat.html)に置く。どの記録も実 Windows、実 GitHub、リモート D1 を含まない。

## 登録 PoP とホスト観測の結合

基点 `fdb5a91` に対する結合の追加を Linux x64、Node.js 24.24.0、pnpm 11.25.0、固定版 Miniflare/workerd で検査し、成功した。依存境界と Broker・共通テストの型検査も成功した。

## Console セッションによる許可の確定と撤回

2026-12-29 に、`66f63d1` にこの試作を加えた作業ツリーを Linux x64、Node.js 24.24.0、ループバックだけの network namespace で検査し、既存の直接発行と challenge の結合検査とともに成功した。リモート D1、実 GitHub、実ブラウザーは未確認である。

## ゲスト申請の結合

2026-12-29 に Linux x64、Node.js 24.24.0、固定版 Miniflare/workerd、ループバックだけの network namespace で検査した。初回の Rust 1.99.0-nightly での確認とは別に、`7417370` で rustc と Cargo の両方が指定版の 1.94.0 であることを確かめ、申請の結合検査と既存の登録 PoP の検査に成功した。VM からの送信、Windows ホスト、実 GitHub は未確認である。

## 署名による challenge の要求

2026-12-29 に、`2b771f1` に署名による challenge の要求を加えた作業ツリーを、同じ Node.js と Rust の版、ループバックだけの network namespace で検査した。専用の結合検査、申請の結合検査、合成発行から git fetch までの31件に成功した。

## git fetch までの結合

2026-12-29 に、親の記述子を継承不可にした `34d9811` を Linux x64、Git 2.34.1、Node.js 24.24.0、Rust 1.94.0 で検査し、29件に成功した。`1054db3` では、同じパイプでの二回目の要求を拒否することと、期限が欠けた IAT を使わずに失効することを加え、31件に成功した。この時点では、Broker への申請は workerd に直接渡していた。

同日、`b249d51` に HTTPS での送信を加えた作業ツリーを同じ版と隔離環境で検査し、従来の31件を含む57件に成功した。

この版の検査の限界は[試作で未検証の範囲](../../verification/hyperv/direct-iat.html#direct-iat-unverified)に記す。
