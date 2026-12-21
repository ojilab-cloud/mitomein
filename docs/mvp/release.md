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
4. オンラインの API から来歴を得る場合は `--bundle` を省略します。API の rate limit と認証要件に従って gh を準備します。オフライン検証では事前に `gh attestation trusted-root` の出力を信頼済み経路で保存し、bundle とともに `--trusted-root <trusted_root.jsonl>` を指定します。ネットワーク遮断・匿名のオフライン動作は実環境で未確認です。
5. 検証が成功した tar のみ、[配布 tar の契約](release-bundle.md)に従い空の専用ディレクトリへ展開します。環境設定の追加とデプロイには別の承認と権限が必要です。

スクリプトは gh の署名検証が成功した JSON のみを使います。gh には repository、signer workflow、独立に許可した signer digest、source ref、完全 source digest、predicate type と self-hosted runner 拒否を指定します。証明書の source、builder、呼び出し元 workflow と digest、push、public、github-hosted、OIDC issuer と、検証済み timestamp の存在を確認します。

predicate は署名済みでもテナントが操作できる値なので、証明書に代わる根拠にはしません。SLSA v1、workflow buildType、externalParameters のキー集合と workflow の repository・ref・path を一致させ、未知の externalParameters を拒否します。subject は release.tar 一件、sha256 は手元のバイト列と一致することを求めます。

## 拒否試験と未確認の証跡

`pnpm run check:release-builder` は builder の隔離試験に加え、release の権限・SHA 固定・CI 依存、gh の失敗時拒否、ポリシーの各必須値・subject・未知の入力の拒否を検査します。実際の publish shell を偽 GitHub API で実行し、新規公開、同一 run の再試行、空の draft の再開、部分 draft の拒否と手動復旧メッセージ、重複 draft、別 SHA の tag、asset の不一致、公開済み asset 欠落、API 障害を確認します。偽 API も tag 指定の REST 取得では draft を返さず、push 権限の一覧でのみ draft を返します。これは実署名や実 Release の互換性の証拠ではありません。

初回の実公開後、担当者は次の結果を対象 commit、run URL、Release URL、gh の版、builder digest、bundle と Rekor の記録への参照とともに残します。これらが揃う前に SLSA Build L3 達成とは主張しません。

| 確認項目 | 実環境の状態 |
| --- | --- |
| main push と同一 SHA の CI、builder、公開の連動 | 未確認 |
| raw artifact の受け渡しと公開 Sigstore での署名 | 未確認 |
| 完全 SHA 参照時の Build Signer URI/Digest と source の実値 | 未確認 |
| 匿名での二つの asset 取得と正常検証 | 未確認 |
| tar の末尾 1 byte 改変、bundle 欠落・不正による拒否 | 未確認 |
| 正常な tar を誤った signer digest、別 source SHA/ref で検証した拒否 | 未確認 |
| 同じ run の再実行で同一 tag と検証済み asset を保持 | 未確認 |

既存の gh と Sigstore による標準検証だけを使用します。来歴の真正性は古典暗号、GitHub Actions/OIDC の隔離と制御、Fulcio・Rekor と信頼ルートに依存します。耐量子署名、hermetic build、異なるツールチェーン間の再現性、管理者侵害への耐性は保証しません。
