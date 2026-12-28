# DA の発行モデルを Lean 4 で再検証する

これは [Issue #80](https://github.com/ojilab-cloud/mitomein/issues/80) の条件付き形式仕様です。[Issue #60](https://github.com/ojilab-cloud/mitomein/issues/60) の初回委譲と再委譲の**発行確定**だけを扱います。署名、交換、Broker の実装や Provider の実効権限を証明したものではありません。

## 対象仕様の版

モデル版は **DA issuance v2（2026-12-27）** です。設計の基点はリポジトリの `a7bd9a9da24a55f5b2343c16b84eeb77d50e9728` です。Issue 本文は編集可能なので、照合した本文とコメントの Markdown スナップショットの SHA-256 を記録します。

| 要求 | SHA-256 |
| --- | --- |
| #60 | `cfbac76cb5ea2a66c019a6a815c5ae7547bf135f70bd5e9c999435170559260a` |
| #80 | `3def08f37dc289436f111af111e8213b0e87c386c6488bc893781f49d338b693` |

#80 の「Policy の版」は内容を特定する不変 ID として表します。現行の [Policy 契約](../docs/design/delegation-policy.md)にない更新可能な版や独立した Policy Approval は追加しません。複数 Policy の加算評価はこのモデルには含めません。[仮定と差分](ASSUMPTIONS.md)を先に確認してください。

## 読み順

1. [ASSUMPTIONS.md](ASSUMPTIONS.md)：信頼する入力、時刻・集合の意味、対象外、未決判断。
2. [INVARIANTS.md](INVARIANTS.md)：INV-01〜05 の量化範囲と実際の定理文の読み方。
3. [TRACEABILITY.md](TRACEABILITY.md)：#60 と #80 から定義・定理・仮定・具体例を相互参照。
4. [Delegation.lean](Delegation.lean)：一段の発行条件と状態遷移。
5. [Proofs.lean](Proofs.lean)：任意の有限履歴についての帰納証明。
6. [Examples.lean](Examples.lean)：実際に到達可能な正常系と拒否例。
7. [Audit.lean](Audit.lean) と [check.py](check.py)：公理依存と検証器自身の拒否検査。

## 用語

| 用語 | モデル |
| --- | --- |
| 権限原子 | `Atom`。対象と操作の組。`Within` は原子ごとの集合包含 |
| 主体 | 一人の `Principal.human` と任意個数の `workload` |
| 発行内容 | `Body`。申請、受領者、方式、権限、根拠、期限、再委譲可否 |
| 親参照 | `Chain.child`。既発行の不変記録への有限参照 |
| 確定順 | `State.serial`。同時刻でも各遷移で増える一意の確定番号 |
| 発行履歴 | 空状態からの `Reachable`。`Steps` は任意の有限な後続遷移列 |
| 発行来歴 | `Provenance`。実際の発行状態から最終状態までの履歴と、それ以前の具体的な Human 確定操作 |

## クリーン環境での再検証

Linux x86-64 で Docker Engine を利用できれば、ホストに Lean、Python、pnpm を入れる必要はありません。rootless Docker で実行できます。ホストの特権、秘密値、資格情報、Docker ソケットをコンテナへ渡しません。

リポジトリのルートで `docker build --pull --no-cache --progress=plain -t mitomein-formal:lean4 formal` を実行します。続いて `docker run --rm --network=none --read-only --tmpfs /tmp:rw,nosuid,nodev --cap-drop=ALL --security-opt=no-new-privileges mitomein-formal:lean4` を実行します。

ビルド時だけ Ubuntu パッケージと公式 Lean 配布物を取得します。ベースイメージの digest、[lean-toolchain](lean-toolchain) の Lean 4.19.0、[配布物の SHA-256](lean-release.sha256)を固定しています。証明の外部依存はなく、標準ライブラリ `Std` と検証器用の `Lean` はこの配布物に同梱されています。OS の apt パッケージの byte-for-byte 再現性までは主張しません。

実行時はネットワークなし・非 root（UID 10001）です。読み取り専用のソースから一時ディレクトリを作り、既存の `.olean` やホストのキャッシュを使わず、Lean のカーネルで全証明を作り直します。Lean は一度に一つのモジュールを一スレッドで検査します。

成功時は Lean の版、各モジュールの検査結果、各定理の公理依存、`Axiom audit passed`、`Verifier self-tests passed` を表示し、最後に `PASS: clean Lean proofs, examples, axiom audit, and verifier self-tests.` を出して終了コード 0 になります。検査した定理数は自動生成補題も含むため固定しません。

## 公理と検証器の検査

主要定理に `#print axioms` を実行します。さらに同じ Lean API `collectAxioms` で `DA` 名前空間の全定理を列挙し、例と自動生成補題を含めて推移的な依存を監査します。許可する論理公理は Lean 標準の `propext`、`Quot.sound`、`Classical.choice` だけです。業務上の仮定はこれとは別に [A-01〜08](ASSUMPTIONS.md)で扱います。

ソースガードは `sorry`、`admit`、独自 `axiom`、`native_decide`、`unsafe` などの回避手段を拒否します。警告もエラーにします。検証器の自己テストは、実際に独自公理と不完全な証明を一時モジュールへ注入し、前者を依存監査、後者を Lean が拒否することを確認します。正常例は `decide` が生成した証明項をカーネルで検査し、ネイティブ評価の結果を公理として取り込みません。

## CI 導入案と適用範囲

専用ワークフロー案 `.github/workflows/formal.yml` は、PR、merge group、main 更新ごとに上記と同じ Docker コマンドを実行する設定です。正式な導入には追加承認が必要であり、このモデルの自動 CI 検証はまだ導入されていません。承認・導入前でも、上記の Docker コマンドだけで直接検証できます。ワークフロー案は本番の秘密や書き込み権限を使わず、MVP の `pnpm run check` とは独立しています。

## インスタンス内の発行と撤回

1 インスタンスを管理する Human は 1 人です。Workload は許可された範囲で再委譲を申請できますが、子の Assertion を発行する署名権限は受け取りません。インスタンスの DA だけが発行を確定し、署名します。Lean の `Step.issue` は発行の確定を表し、署名処理や鍵の保護は証明対象外です。

発行規則には `ancestorEvidence` を採用します。事前承認か個別承認かによらず、本人が撤回した根拠を子孫が新規発行に使い続けられないようにするためです。起動関係ではなく、その委譲が依存する根拠を辿ります。同じ Workload への独立した直接委譲は、撤回した根拠に依存しない限り影響を受けません。

この規則は発行ごとに祖先を読み直す実装を要求しません。撤回世代（Epoch）で検証結果を再利用する場合も、撤回確定後に古い検証結果で発行できず、参照モデルと同じ判定になることが必要です。キャッシュは権限の根拠ではなく、現モデルはその同値性を証明していません。
