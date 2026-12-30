# Console からの CLI セッション個別失効の検査（2026-12-28）

[観測記録](../README.md)

判定基準は [Console からの CLI セッション個別失効の検査](../../verification/testing/local-checks.html#console-cli-session-revocation)が定める。

| 項目 | 内容 |
| --- | --- |
| 実行日 | 2026-12-28 |
| 対象 | 基点 `ff11785` に追加した `pnpm run test:console:cli-sessions` |
| 環境 | Linux x64、Node.js 24.24.0、Chrome 159.0.8154.58、Rust 1.99.0-nightly、固定版の Miniflare と workerd |
| 種別 | ローカルの合成環境。実 Chrome、実 Rust CLI、Broker、workerd、ローカル D1 を接続。OP、GitHub、TLS は合成。外向き通信と本番の秘密は不使用 |

## 結果

- 同名で期限の異なる 2 セッションから発行した後、Drawer のキャンセルでは状態が変わらなかった。
- 完全な ID で指定した 1 件だけを失効した。その CLI は発行を拒否されて子プロセスを起動せず、他方の CLI は発行を継続できた。
- 直リンクと再読み込みの応答が 200 で、CSP が付いた。再読み込み後の一覧から対象が除かれた。
- Console セッションを actor とする監査記録を確認した。
- 画面は、配信済みトークンの失効を成功として扱わなかった。
- 秘密は保存されなかった。

## 未確認の範囲

実 Google、実 GitHub、リモートの D1 と Workers、実端末を紛失した後の操作は確認していない。
