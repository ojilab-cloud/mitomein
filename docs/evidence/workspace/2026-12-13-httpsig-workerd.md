# ローカル workerd での HTTP 署名の検査（2026-12-13）

[観測記録](../README.md)

この記録で使った検査は、同じ要求を Broker の経路で確かめる[署名付きセッション経路の検査](../../verification/testing/local-checks.html#signed-session-route)と重なるため、後に削除した。検査の実装と当時の判定基準は `eb6ac63` まで残っている。以下は当時の版の履歴である。

| 項目 | 内容 |
| --- | --- |
| 実行日 | 2026-12-13 |
| 対象 | 基点 `e9eb60e924348a48f6656655f0b224b70701dbb6cf40a9103f1b6204bb5b97c0` に追加した `pnpm run test:httpsig:workerd` |
| 環境 | Linux x64、Node.js 26.12.1、pnpm 11.25.0、Miniflare 5.20261019.2-beta、workerd 1.20261019.1（lockfile で固定） |
| 設定 | compatibilityDate は Broker と同じ 2026-10-01。`webcrypto_modern_algorithms` フラグを明示 |
| 種別 | ローカルの合成環境。テスト用の公開済み seed 以外の秘密は不使用 |

## 結果

- workerd 自身の Web Crypto による AKP の import、ML-DSA-65 の検証、Thumbprint と digest の計算に成功した。
- 正常な GET、POST、空本文の POST を受理した。
- メソッド、URL、本文、署名、keyid、alg の改変と、別の公開鍵を拒否した。
- 本文だけの改変は、署名自体が有効でも digest の照合で拒否した。
- 同じ版と日付でフラグを外した単独の import 検査は、NotSupportedError（Unrecognized key import algorithm）で失敗した。
- 本番 Broker の配布設定にも同じ互換性フラグを設定している。

## 未確認の範囲

この時点では、Broker の経路と再送防止、CLI のネットワーク送信、実環境の Workers、ログインと鍵の結び付けを確認していない。Broker の経路と再送防止は[署名付きセッション経路の記録](2026-12-13-signed-session-route.md)、ログインと鍵の結び付けは [CLI と workerd の統合検査の記録](2026-12-13-cli-workerd.md)が扱う。
