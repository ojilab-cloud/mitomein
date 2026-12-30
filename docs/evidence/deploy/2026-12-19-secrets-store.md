# Secrets Store 移行のオフライン確認（2026-12-19）

[観測記録](../README.md)

判定基準は[check:deploy と dry run が示す範囲](../../verification/deploy/index.html#check-deploy-scope)が定める。ローカルの合成環境での結果であり、実秘密の取得とリモート操作は行っていない。

2026-12-19 に Secrets Store 移行を Linux x64、Node.js 26.12.1、pnpm 11.25.0、cf 1.0.0-beta.21 で検証した。当時の 3 モードの build と prebuilt dry run が合成値だけで成功し、成果物の Store バインディングは順に 1、1、2 個、旧 secret 宣言は 0 個で、秘密のダミー値を含まなかった。Miniflare/workerd では未登録・削除・不正 PEM の拒否、登録後の有効化、旧値の不使用を確認した。`pnpm run check` も成功したが、指定 Node.js 24.24.0 との差は残る。

同日の `65d4641a64e7956a354c5cc9df2ecb09bdc27bcd` のレビューでは、cf 1.0.0-beta.21 のローカル検査で合成値だけを使い、`console-login`、`cli-pairing`、`github-link`、`github-issuance` の build と prebuilt dry run が成功した。成果物の Store 宣言は順に 1、1、2、4 個で、秘密のダミー値を含まなかった。この検証では実秘密の取得、リモートの登録・反映・旧 secret 削除を行っていない。実アカウントの権限、Store の参照、実ログイン・GitHub 発行、移行時の切り戻しは Human が認めた実環境で別途確認する。
