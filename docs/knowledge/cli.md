# Git の credential helper に届く情報

[外部知識](README.md)

Git が credential helper に渡す情報について、Mitomein の CLI が前提にする観測をまとめる。この観測から導いた責務の分担は[起動側と credential helper の分担](../architecture/cli/index.html#git-helper-division)が定める。

## 観測

| 事項 | 内容 | 種別 | 対象の版 | 確認日 |
| --- | --- | --- | --- | --- |
| helper の get に届く項目 | `credential.useHttpPath` を有効にしても、helper の get に届くのは HTTPS のプロトコル、ホスト、パスだけだった | 自分で観測した結果 | Git 2.34.1 | 記録なし |
| 操作による違い | clone、fetch、pull、push と、Workflow を変更する push で同じだった | 自分で観測した結果 | Git 2.34.1 | 記録なし |

移行元は `docs/mvp/cli-github.md`（`9fa28f6` 時点。最終変更は 2026-12-29 の `f2872e0`）である。移行元は観測した日付、対象コミット、手順を記録していない。最終変更日は確認日の代わりにならない。

## 成り立たなくなる条件

Git の版が変わり、helper に操作の種別や参照先が渡るようになった場合は、この前提と分担を見直す。他の版での挙動は確認していない。
