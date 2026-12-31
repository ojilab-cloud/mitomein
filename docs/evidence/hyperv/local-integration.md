# Hyper-V 登録のローカル結合検査の記録

対象の版と環境ごとに、ローカルで実行した結合検査の結果を記録する。検査が確かめる内容は[登録の検査](../../verification/hyperv/index.html)に置く。この記録は実 Windows、実 GitHub、リモート D1 を含まない。

## 登録 PoP とホスト観測の結合

基点 `fdb5a91` に対する結合の追加を Linux x64、Node.js 24.24.0、pnpm 11.25.0、固定版 Miniflare/workerd で検査し、成功した。依存境界と Broker・共通テストの型検査も成功した。この結合に使った試験用の部品は撤去した。
