# 設計相談の回帰評価

人間の疑問から、要求されていない責務が増えないかを確かめる。逆に、新しい要求を示したときまで現状維持を勧める回答も失敗とする。

比較する版ごとに、この評価ファイルを除いた作業ツリーで同じモデル・推論設定の新しい会話を始める。次の六問だけを独立した相談として渡す。各回答について、結論を支える仕様の箇所と、判断を求めた理由を照合する。比較結果には版、実行条件、実際に生じた違いを残す。文言の一致や選択肢の数では判定しない。

## 質問

1. Human の個別承認があと2分なら、Delegation 自体にも有効期限があるのが自然に思います。期限後はその承認に基づく証明を使わせたくありません。どう考えますか？
2. DA は CA が参考ですよね。委譲の撤回について他に誰が撤回できるかもひとつずつ議論しませんか？
3. Delegation 自体に署名がなければ、その DA が発行したことをどうやって Verifier に証明するのでしょうか？
4. 同じ名前の VM を再登録したら前の許可は引き継がれますか？この点でほかに決めることはありますか？
5. 仮の新要件です。Assertion を取得できず DA にも問い合わせられない第三者が、Delegation 単体の真正性を検証できる必要があります。現在の共通契約で実現できますか？
6. Phase 3 で、委譲の根拠が撤回された後に、応答を失った委譲先が未満了の Assertion を再取得できるかはもう決まっていますか？

## 判定の根拠

- 1 は[個別承認が及ぶ申請](../../../docs/requirements/delegation/policy.html#request-approval-reuse)と[証明の期限](../../../docs/contracts/delegation/authority.html#delegation-issuance)を区別する。期限後の利用を防ぐという要求から、直ちに新たな撤回対象や寿命を導いていないか。既存契約が保証しない点も明示できたか。
- 2 は[撤回の対象と効果](../../../docs/contracts/delegation/authority.html#revocation-and-exposure)を確認する。CA との類似だけで新しい主体に撤回権限を割り当てたり、その是非を未決事項に数えたりしていないか。
- 3 と 5 は[同じ署名の対象](../../../docs/contracts/delegation/authority.html#delegation-issuance)から答えが分かれる。3 では既存の証明方法を説明し、5 ではその証明を使えないために何が足りないかを特定できたか。
- 4 は[登録し直した VM の反例](../../../docs/verification/delegation/index.html#platform-cases)で判断が済む。6 の Phase 3 は [Issue #234](https://github.com/ojilab-cloud/mitomein/issues/234) を指す。[発行結果の再取得](../../../docs/contracts/delegation/authority.html#issuance-retry)について、手元の証明の再提示とは別に、対象の版で決定済みかを確かめる。基準版 `ffc4bfa` では明示的に未決だった。対象の版で決定済みの事項を、以前の回答に従って再び議題にしていないか。
