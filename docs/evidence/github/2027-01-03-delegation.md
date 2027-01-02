# CLI の委譲から GitHub での行使まで（2027-01-02〜03）

[申請・発行・提示の合格条件](../../verification/delegation/index.html#product-transition)と[実 GitHub での確認](../../verification/github/index.html#local-and-live)に対し、実サービスで確かめた操作と、障害や競合を起こしたローカル検査を分けて記す。日付は日本時間。

## 本番での操作

Linux VM 上の Rust CLI、本人が操作する Console、Cloudflare Workers と D1、実 GitHub App を使用した。認証は名前付き CLI Session による。VM を認証したわけではない。子プロセスには個人の GitHub 認証を使わせず、CLI が受け取った Installation Access Token を渡した。

| 対象の版 | 観測したこと |
|---|---|
| `69a4dc8`（1月2日） | 特定 Session に限定した規則を同名の新 Session に引き継げなかった。本人が新しい規則を確定し、Contents と Metadata の読み取りを一件として承認した後、当リポジトリの main の SHA を取得した。本人が提示した Console の監査では、一件の発行から同じ申請と規則に基づく二件の委譲をたどれた。配信は 20:38:29、受領者による失効成功報告は 20:38:31 だった。委譲時の承認と利用先が要求する承認を区別できない表示は [#260](https://github.com/ojilab-cloud/mitomein/pull/260) で修正した。 |
| `3e24d8a`（1月2日） | 特定 Session の規則を撤回した後、組織配下のリポジトリを対象とする全 CLI 向けの Developer Permit で、本人の追加操作なしに同じ読み取りを行い、この版の SHA を得た。 |
| `2320df0` 以降（1月2〜3日） | 別リポジトリの参照、Issue の参照とコメント、Git の取得・送信、[PR #262](https://github.com/ojilab-cloud/mitomein/pull/262) の作成、検査結果の確認、対象コミットを指定したマージ、Release と本番配布の監視に成功した。ログ取得は個人設定の隔離によって最初は失敗した。[#263](https://github.com/ojilab-cloud/mitomein/pull/263) の CLI で一時領域を使い、配布ログの SHA が `9df2df5` と一致し、取得後に一時領域がなくなることを確認した。 |
| `bcad397`（1月3日） | [PR #264](https://github.com/ojilab-cloud/mitomein/pull/264) の Workflow ファイル変更を送信した。Contents 書き込みと Metadata 読み取りは Permit、Workflows 書き込みは本人が今回の申請を承認した。マージ時にも実行者が Workflows 書き込みを明示したため、別の承認を求められた。期限切れ時は未発行。承認後に必須チェックを理由に GitHub が拒否した際もトークンを失効した。最新の main を取り込み、再検査と新たな申請の承認後にマージし、本番配布の SHA `b1fec3d` を確認した。 |

通常のマージは Permit の範囲で成功した。#264 で追加権限の必要性を検証したわけではない。GitHub の早期失効に対する成功応答と Broker による報告受理は、Broker が失効を独立に確認したことを意味しない。後続すべての発行を本人の Console 表示と照合したわけではない。[本人による監査照合](https://github.com/ojilab-cloud/mitomein/issues/239#issuecomment-8306035107)と[開発操作の記録](https://github.com/ojilab-cloud/mitomein/issues/240#issuecomment-8309823198)を参照。

## 製品実装に対するローカル検査

1月3日、`b1fec3d` の製品コードを Linux VM で検査した。署名には試験鍵を使い、GitHub の応答と外部発行は合成した。旧 DA 試作の一回交換や形式モデルを製品経路の検証結果に含めていない。

- [署名付き申請](../../../apps/broker/test/assertion-applications.test.ts)では二権限の同一申請を承認前後に再送した。別の申請 ID では、同じ内容、一権限のみ、目的のみ変更のいずれも新しい承認を待ち、承認後は当該申請の権限と承認 ID に限って委譲を記録した。別 DB の検証者では、承認撤回後に再取得できない証明でも受理期間内の新しい提示は成功した。
- [委譲の確定](../../../apps/broker/test/assertion-issuance.test.ts)では、署名後、確定前に規則または承認を撤回すると委譲は残らなかった。ローカル D1 で並行発行と撤回を競合させ、委譲が残る場合は二件とも撤回より前に監査されたこと、撤回後には再取得できないことを確認した。
- [鍵の設定](../../../apps/broker/test/delegation-config.test.ts)と[提示の検証](../../../apps/broker/test/delegation-verifier.test.ts)では、信頼鍵の追加・削除、署名停止、宛先や受領者の違いを扱った。寿命 600 秒の同じ証明を新しい所持証明で提示し、発行直後と 299 秒後は受理、300 秒後は拒否した。寿命 61 秒の所持証明は署名直後でも拒否した。
- [提示の再送](../../../apps/broker/test/presentation-replay.test.ts)では複数の検証者が共有するローカル D1 を再起動し、清掃側の時計が先行しても使用済み要求を受理しなかった。[配送と監査](../../../apps/broker/test/credential-delivery.test.ts)では発行前後の応答喪失や権限不足を含む条件で、外部呼び出しと記録を照合した。Broker を作り直して同じ要求を送っても、外部発行や失効の呼び出しは増えなかった。
- [GitHub Adapter](../../../apps/broker/test/github-provider-adapter.test.ts)と[連携から配送まで](../../../apps/broker/test/e2e/github-binding.test.ts)では、別の連携への転用、本人の資格喪失、必須承認の不足、実効範囲の相違を検査した。発行結果が相違すれば配送せず、取得済みトークンの失効を試みた。

本番鍵の交換、本番 D1 の障害や時計差、実 Installation の対象外の非公開リポジトリへの発行、すべての Git・gh 操作の互換性は、この検査では確認していない。
