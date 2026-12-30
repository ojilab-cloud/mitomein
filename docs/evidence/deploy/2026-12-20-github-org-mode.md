# github-org モードのローカル検査（2026-12-20）

[観測記録](../README.md)

判定基準は[配布モードの宣言とローカル workerd の検査](../../verification/deploy/index.html#mode-declaration-checks)が定める。ローカルの合成環境での結果であり、実秘密の取得とリモート操作は行っていない。

2026-12-20 に基点 `22bfc008023051f6b52bb4b9f41723344a63b668` へ本変更を加え、Linux x64、Node.js 26.12.1、pnpm 11.25.0、cf 1.0.0-beta.21 で検査した。関連 4 ファイルの 362 テストと `pnpm run check` が成功した。5 モードすべての build、`check:deploy`、`--no-provision` 付き prebuilt dry run が合成値だけで成功し、text vars は順に 7、12、8、9、17 個、Store 宣言は 1、1、2、4、4 個だった。指定 Node.js 24.24.0 と実環境は未確認である。
