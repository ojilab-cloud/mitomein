# GitHub Release の自動配布と検証

[MVP](README.md) · [配布 tar の契約](release-bundle.md) · [開発環境と検証](engineering.md)

main への push ごとに、同じ SHA の検査、ビルド、来歴の署名、照合、公開を順に実行します。[release.yml](../../.github/workflows/release.yml) が公開するのは、`sha-<source SHA の先頭 12 桁>` の GitHub Release に添付した `release.tar` と `release.tar.sigstore.json` です。CLI バイナリは含みません。公開物を展開する前に、利用者自身が以下の検証を行います。

## 実行と権限の境界

| ジョブ | 権限 | 実行する処理 |
| --- | --- | --- |
| ci | contents: read | 同じ run・同じ source SHA で `pnpm run check` を実行する |
| builder/build | contents: read | 秘密と署名権限なしで依存を取得し、環境非依存の tar を作る |
| builder/attest | id-token: write、attestations: write | tar を展開・実行せずにハッシュし、actions/attest で署名する |
| verify | contents: read | バンドルの署名と証明書・predicate の期待値を照合する |
| publish | contents: write | checkout せず、照合済みのバイト列を Release に添付する |

builder は `ojilab-cloud/mitomein/.github/workflows/mitomein-build.yml@4c119304a64b60e7b5a12a02d63969ee09f98c19` に固定します。inputs、secrets、vars を渡しません。build と attest は別の GitHub-hosted VM を使い、キャッシュは使いません。署名には GitHub OIDC、公開 Sigstore の Fulcio と Rekor、GitHub Attestations を使います。独自の署名や再署名は加えません。

CI は既存の CI workflow の check ジョブと同じ処理です。両者の一致を静的試験で強制します。ローカル reusable CI の参照は完全 SHA 固定にならず、固定済みの過去 CI には workflow_call がないため、release 内で同一ジョブを実行します。別 run の CI の完了通知を根拠にしないので、main の HEAD と検査対象がずれることはありません。

## 再実行と競合

手動復旧は Actions の同じ run の「Re-run failed jobs」または「Re-run all jobs」で行います。workflow_dispatch と任意 SHA の入力は設けません。builder は呼び出し元 repository、release.yml、push、refs/heads/main と GitHub-hosted runner を確認します。

concurrency は source SHA ごとで、実行中の run を取り消しません。Actions artifact は保持 1 日のジョブ間転送専用です。最終配布には期限付きでない GitHub Releases を使い、artifact の失効後も Release の二つのファイルを再取得できます。ただし管理者による削除まで防ぐものではありません。artifact は ID で受け渡し、run ID と attempt を名前に含め、過去 attempt を上書きしません。期限切れ後は全ジョブを再実行します。main の新しい HEAD から別 run を起動する復旧ではありません。

公開は軽量 tag を対象 SHA に原子的に作成してから、draft Release を作り、二つの asset を添付します。push 権限で Release 一覧を全ページ取得し、tag が一致する draft または公開済み Release を一つだけ選びます。複数あれば拒否し、以後はその Release ID で取得・添付・公開します。既存 tag が別 SHA または annotated tag なら拒否します。12 桁の衝突でも tag を動かしません。API エラーは 404 とそれ以外を区別し、通信や権限の障害を「まだ存在しない」と扱いません。

既存 asset は上書きしません。tar の digest が異なれば失敗します。公開済み Release の bundle は、同じ source と tar に対して検証できれば、再署名で新しい bundle のバイト列が変わっても保持します。read 権限の verify ジョブには draft が見えないため、以前の draft の異なる bundle は検証済みとして扱いません。

空の draft は同じ Release ID で再開できます。二つの asset がすでに揃い、今回の検証済み digest と一致する draft も公開できます。ただし bundle の新規添付は同じ publish attempt で tar を添付した場合に限ります。tar だけの部分 draft、または全ジョブ再実行で以前の draft bundle と digest が異なった場合は拒否します。エラーに示した draft を管理者が削除し、tag は残したまま、同じ run を再実行してください。verify の権限を広げて自動復旧することはしません。重複 draft がある場合も管理者が重複を解消してから同じ run を再実行します。公開済み Release に不足があれば失敗します。公開直前に tag、asset 名集合と両 asset の digest を再取得して確認します。設定の Immutable Releases には依存しません。他の管理者による照合直後の競合書き込みまでは防げないため、利用者の検証も必要です。

## 利用者が固定する信頼の起点

検証用の Node.js、gh 2.92.0 以上、[検証スクリプト](../../scripts/verify-release.mjs)とその lib、[期待値](../../release/expectations.json)を、利用者がレビューした版で別途保存します。検証対象の commit から取得した期待値を、そのまま信用する手順にはしません。配布者が任意の builder を自分で許可できてしまうためです。

利用者は `allowedSignerDigests` を独立に固定します。builder 更新を許可するときは、新旧 builder の差分をレビューし、対象 SHA が公式 main の祖先であることも確認します。`gh api repos/ojilab-cloud/mitomein/compare/<builder SHA>...main --jq .status` が `ahead` または `identical` であることが条件です。`diverged`、`behind`、API 失敗は承認しません。GitHub が fork ネットワーク内の別 commit を公式 repository のパスで解決する可能性は未確認であり、この到達可能性確認を省略しません。

builder を更新する側は、先に builder 変更を main に取り込み、次の PR で release.yml の完全 SHA と期待値を更新します。CI は builder SHA が検査対象 commit の祖先であることと、許可リストとの一致を確認します。利用者は更新ごとにレビューして許可します。古い SHA は過去の公開物を検証する必要がある間だけ保持し、欠陥があれば除外して告知します。

## 第三者による取得と検証

1. 取得したい source の完全な 40 桁 SHA を、利用者が認めた変更履歴から決めます。tag 名だけからは決めません。
2. 空の取得ディレクトリで、公開 URL `https://github.com/ojilab-cloud/mitomein/releases/download/sha-<先頭12桁>/release.tar` と、末尾に `.sigstore.json` を加えた URL をブラウザまたは curl の失敗検出付きダウンロードで取得します。GitHub Release asset は公開後には匿名取得できます。
3. 信頼済みのスクリプトを使い、`node <信頼済みツール>/scripts/verify-release.mjs <release.tar> --policy <信頼済みexpectations.json> --source <40桁SHA> --bundle <release.tar.sigstore.json>` を実行します。成功した source SHA と sha256 を記録し、終了コードが 0 の場合だけ先に進みます。失敗時に手動の digest 照合だけで代替しません。
4. オンラインの API から来歴を得る場合は `--bundle` を省略します。API の rate limit と認証要件に従って gh を準備します。オフライン検証の準備では `gh attestation trusted-root` の出力を信頼済み経路で保存し、bundle とともにスクリプトの `--trusted-root <trusted_root.jsonl>` を指定します。これは gh の `--custom-trusted-root` に渡されます。ネットワーク接続下での保存済みルート指定は成功しましたが、ネットワーク遮断・匿名のオフライン動作は実環境で未確認です。
5. 検証が成功した tar のみ、[配布 tar の契約](release-bundle.md)に従い空の専用ディレクトリへ展開します。環境設定の追加とデプロイには別の承認と権限が必要です。

スクリプトは gh の署名検証が成功した JSON のみを使います。gh には repository、signer workflow、独立に許可した signer digest、source ref、完全 source digest、predicate type と self-hosted runner 拒否を指定します。証明書の source、builder、呼び出し元 workflow と digest、push、public、github-hosted、OIDC issuer と、検証済み timestamp の存在を確認します。

predicate は署名済みでもテナントが操作できる値なので、証明書に代わる根拠にはしません。SLSA v1、workflow buildType、externalParameters のキー集合と workflow の repository・ref・path を一致させ、未知の externalParameters を拒否します。subject は release.tar 一件、sha256 は手元のバイト列と一致することを求めます。

## 自動拒否試験の範囲

`pnpm run check:release-builder` は builder の隔離試験に加え、release の権限・SHA 固定・CI 依存、gh の失敗時拒否、ポリシーの各必須値・subject・未知の入力の拒否を検査します。実際の publish shell を偽 GitHub API で実行し、新規公開、同一 run の再試行、空の draft の再開、部分 draft の拒否と手動復旧メッセージ、重複 draft、別 SHA の tag、asset の不一致、公開済み asset 欠落、API 障害を確認します。偽 API も tag 指定の REST 取得では draft を返さず、push 権限の一覧でのみ draft を返します。これは実署名や実 Release の互換性の証拠ではありません。

## 初回 tar の公開証跡と実環境の検証

2026-12-21 の初回公開について、以下の公開物を検証しました。対象はこの `release.tar` のみであり、CLI バイナリ、後続リリース、MVP 全体の完成を評価したものではありません。

| 対象 | 公開参照・実値 |
| --- | --- |
| source | [dc7e55e923fb4ca5563f1608b242361bf4c853a3](https://github.com/ojilab-cloud/mitomein/commit/dc7e55e923fb4ca5563f1608b242361bf4c853a3) |
| main push の Release run | [50832985555 / attempt 1](https://github.com/ojilab-cloud/mitomein/actions/runs/50832985555/attempts/1)。同じ source の ci、build / build、build / attest、verify、publish が成功 |
| 別 run の通常 CI（参考） | [50832985112](https://github.com/ojilab-cloud/mitomein/actions/runs/50832985112)。公開の根拠には同じ Release run 内の ci を使用 |
| Release | [sha-dc7e55e923fb](https://github.com/ojilab-cloud/mitomein/releases/tag/sha-dc7e55e923fb)。source を指す軽量 tag、公開済み |
| tar | [release.tar](https://github.com/ojilab-cloud/mitomein/releases/download/sha-dc7e55e923fb/release.tar)、332288 bytes、sha256 `effc9872c17c85de23cb933aaba2106c599bd72bd5b895bd48d4c7018342fc7d` |
| bundle | [release.tar.sigstore.json](https://github.com/ojilab-cloud/mitomein/releases/download/sha-dc7e55e923fb/release.tar.sigstore.json)、10766 bytes、sha256 `3fc1a456e43f1216e4e049acfd7a0bbefd1c71a1056839f84e02acc3029df7b4` |
| Build Signer URI / Digest | [mitomein-build.yml@4c119304a64b60e7b5a12a02d63969ee09f98c19](https://github.com/ojilab-cloud/mitomein/blob/4c119304a64b60e7b5a12a02d63969ee09f98c19/.github/workflows/mitomein-build.yml)。main の祖先であることも確認 |
| Rekor | [logIndex 4528514182](https://rekor.sigstore.dev/api/v1/log/entries?logIndex=4528514182)、integratedTime 1797866732（2026-12-21T15:25:32Z）。bundle 内の記録と照合 |

実装付属のスクリプトと同じ commit の期待値による正常検証は終了コード 0 でした。ただし、これは信頼の起点を独立に固定した検証ではありません。別途、候補のスクリプトと期待値を使わず、source と signer digest を固定して gh 2.92.0 で検証しました。二つの asset は公開 URL から認証なしの curl で再取得でき、GitHub Release API の asset digest とも一致しました。匿名の `gh release download` は認証を要求したため、匿名取得の証拠には使っていません。

独立検証では `gh attestation verify` に `--repo ojilab-cloud/mitomein`、`--signer-workflow ojilab-cloud/mitomein/.github/workflows/mitomein-build.yml`、`--signer-digest 4c119304a64b60e7b5a12a02d63969ee09f98c19`、`--source-digest dc7e55e923fb4ca5563f1608b242361bf4c853a3`、`--source-ref refs/heads/main`、`--cert-oidc-issuer https://token.actions.githubusercontent.com`、`--predicate-type https://slsa.dev/provenance/v1`、`--deny-self-hosted-runners` を指定しました。付属スクリプトは issuer を gh のフラグではなく、検証済み JSON のポリシー照合で確認します。

| 実環境の試験 | 結果 |
| --- | --- |
| 正常な tar と公開 bundle（`--bundle`） | 終了コード 0。証明書と predicate の source、builder、caller、push、public、github-hosted、subject を照合 |
| 正常な tar と Attestations API（`--bundle` なし） | 終了コード 0。statement は公開 bundle と完全一致 |
| 保存した trusted root を `--custom-trusted-root` で指定 | 終了コード 0。ただしネットワークは接続したまま |
| tar の末尾 1 byte を 0x01 に変更 | bundle 指定は終了コード 1（検証失敗）、API 経由は終了コード 1（attestation 404） |
| 正常な tar に誤った signer digest（全桁 0、旧 c38f509…）を指定 | 終了コード 1（BuildSignerDigest 不一致） |
| 正常な tar に別 source digest、別 ref、別 repo、別 signer workflow を指定 | それぞれ終了コード 1 |
| bundle パスが存在しない、空の JSON、別 predicate type を指定 | それぞれ終了コード 1 |
| 同じ run の再実行で tag と検証済み asset を保持、実 draft の再開 | 未実測。自動試験の偽 API による確認とは区別 |
| ネットワーク遮断下のオフライン検証 | 未実測 |

末尾の改変試験では、書き込む値を元のバイトと異なる値にします。この tar の末尾は 0 埋めなので、0x00 の書き込みではバイト列が変わらず、終了コード 0 となりました。期待する signer digest を変える拒否試験は、実際に別 builder が署名した公開物の試験ではありません。bundle パス欠落の拒否も、bundle を省略して API 取得する正常系とは異なります。

## SLSA v1.2 Build L3 の自己評価

[公式の Build requirements](https://slsa.dev/spec/v1.2/build-requirements) に対し、上記の初回 tar は、以下の信頼前提の下で Build L3 の要件を満たすと自己評価します。第三者による認証を受けたという表明ではありません。[GitHub の reusable workflow による L3 構成の説明](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/increase-security-rating)は v1.0 を対象とするため、v1.2 の各要件との対応を以下に記録します。

| 公式要件 | 自己評価と根拠 |
| --- | --- |
| Producer: Choose an appropriate build platform | 満たす。GitHub-hosted runner と完全 SHA 固定の reusable builder を使用。GitHub が提供する基盤の L3 能力を信頼する |
| Producer: Follow a consistent build process | 満たす。main push のみで、dispatch や任意入力はない。固定 builder が repository、caller、event、ref を確認し、利用者向けの期待値を公開している |
| Producer: Distribute provenance | 満たす。Release に bundle を添付し、Attestations API と Rekor でも取得できる。bundle と API の statement の一致を実測 |
| Provenance: Exists | 満たす。SLSA Provenance v1 の subject は release.tar 一件で、手元の sha256 と一致 |
| Provenance: Authentic | 満たす。gh で Fulcio 証明書と Rekor 記録を検証し、証明書と predicate の期待値を照合。GitHub OIDC、Fulcio、Rekor と信頼ルートに依存する |
| Provenance: Unforgeable（署名権限の分離） | 満たす。利用者の build 手順を動かすジョブには OIDC 権限がない。別 VM の attest ジョブだけが署名権限を持ち、checkout も tar の展開・実行もせずハッシュする |
| Provenance: Unforgeable（subject 以外の全フィールド） | 条件付きで満たす。利用者の手順が影響できる subject は仕様上の例外。それ以外は固定 builder の actions/attest が生成し、GitHub の OIDC claim に基づく証明書と照合する。利用者による独立した signer digest 固定と、predicate・証明書の照合が条件 |
| Unforgeable: External parameters fully enumerated | 満たす。externalParameters は workflow の repository・ref・path のみ。builder に inputs、secrets、vars を渡さず、未知のキーを検証で拒否 |
| Isolation: Hosted | 満たす。証明書の runnerEnvironment は github-hosted。self-hosted 拒否指定の検証にも成功 |
| Isolation: Isolated（秘密、並行実行、後続実行） | 満たす。build と attest は別の GitHub-hosted VM で実行された。job ごとに新しい VM を割り当てる[GitHub の隔離保証](https://docs.github.com/en/actions/concepts/runners/github-hosted-runners)に依存する。single-CPU runner は使わない |
| Isolation: Cache poisoning | 満たす。package-manager-cache は false、actions/cache は不使用。確認時の Actions cache も 0 件 |
| Isolation: 遠隔から影響を与えるサービス | 満たす。builder はサービスを公開しない |
| Security Best Practices（基盤への要件） | 確認範囲で違反は見つからなかった。GitHub の基盤管理を信頼する。リポジトリ側の保護と残存リスクは以下のとおり |

### 信頼前提、制限と未実測の範囲

この自己評価は GitHub Actions の VM 隔離、permissions による OIDC 発行制限、control plane による claim 生成と、公開 Sigstore の Fulcio・Rekor を信頼します。利用者は上記 builder digest を配布物と独立に許可し、証明書と predicate を照合する必要があります。配布物と同じ commit の期待値を無条件に信用するだけでは、この前提を満たしません。

確認時の main 保護は PR 必須、strict な必須 check、force push と削除の禁止、bypass actor なしでした。ただし必要承認数は 0 で、一人の maintainer が main を変更できます。Build L3 は Source track の承認や producer 自体の信頼性を代わりに保証しません。repository 設定は allowed_actions が all、sha_pinning_required が false であり、workflow の SHA 固定を設定側では強制していません。

初回 Release は `immutable: false` で、asset は管理権限で変更・削除できます。スクリプトは既存 asset を上書きしませんが、GitHub Release 自体の不変性は保証しません。利用者は取得したバイト列を検証し、変更を検出する必要があります。build の runtime token で同じ run に artifact を置けることも、subject の選択に影響し得ます。subject 以外の来歴を信頼するには、上記の署名分離と照合が必要です。

依存取得先、pnpm、runner image まで閉じた hermetic build ではなく、resolvedDependencies は source commit のみです。既存の gh と Sigstore による標準検証だけを使い、耐量子署名、異なるツールチェーン間の再現性、管理者侵害への耐性は保証しません。同じ run の再実行・実 draft の復旧と、ネットワーク遮断下のオフライン検証は引き続き未実測です。この自己評価をそれらの動作保証には使いません。
