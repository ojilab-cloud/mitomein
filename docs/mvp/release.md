# GitHub Release とビルド来歴

[MVP](README.md) · [配布 tar の契約](release-bundle.md) · [開発環境と検証](engineering.md)

main への push を起点に、[release.yml](../../.github/workflows/release.yml) が同じ source SHA の検査、ビルド、来歴の生成、公開を行います。公開物は `sha-<source SHA の先頭 12 桁>` の GitHub Release に添付する `release.tar` と `release.tar.sigstore.json` です。CLI バイナリは含みません。

## ビルドと署名の境界

[reusable builder](../../.github/workflows/mitomein-build.yml) は `4c119304a64b60e7b5a12a02d63969ee09f98c19` に固定し、inputs や secrets を渡しません。build は読み取り権限だけでソースをビルドします。別の GitHub-hosted VM の attest だけが OIDC と attestations の書き込み権限を持ち、成果物を展開・実行せずにハッシュします。actions/attest が SLSA provenance と Sigstore bundle を生成します。キャッシュは使いません。

publish は署名権限も checkout も持たず、attest が返す immutable artifact ID から両ファイルを取得します。tar のハッシュを attest の出力と照合し、draft に添付した両ファイルを再取得して転送元のバイト列と比較してから公開します。既存 Release と draft は再利用せず、既存 tag を別の SHA に動かしません。通信障害、不完全な添付、照合失敗は公開成功として扱いません。再実行で生成した成果物と過去の成果物の一致は要求しません。不完全な draft が残った場合は、その draft だけを削除し、tag を残して同じ run を初回開始から 30 日以内に再実行します。

この構成は GitHub Actions のジョブ隔離、権限管理、来歴生成と Sigstore の署名基盤を信頼します。GitHub が説明する reusable workflow の L3 構成は SLSA v1.0 を対象としています。SLSA v1.2 の producer と build platform の責務、および保証範囲は公式仕様を参照してください。この文書は認定を表明するものではありません。

## GitHub 公式手段による検証

取得した成果物の検証には、セキュリティ修正済みの GitHub CLI（2.102.0 以降）と公式の `gh attestation verify` を使います。GitHub Attestations API または添付 bundle を利用できます。reusable workflow の署名者として `--signer-workflow` に `ojilab-cloud/mitomein/.github/workflows/mitomein-build.yml` を指定します。固定 builder の識別には `--signer-digest` と上記 SHA を使います。

検証対象の repository は `--repo`、source commit は `--source-digest` で指定できます。信頼する builder と source は取得したファイル自体から決めず、利用者が選びます。追加の期待値、オフライン検証、bundle 指定時の repository 改名に関する制限は公式 CLI の説明に従ってください。独自の検証スクリプトや利用者向け判定基準は配布しません。

## 公式仕様と手順

- [SLSA v1.2 Build requirements](https://slsa.dev/spec/v1.2/build-requirements)
- [SLSA v1.2 Provenance](https://slsa.dev/spec/v1.2/build-provenance)
- [SLSA v1.2 Provenance の配布](https://slsa.dev/spec/v1.2/distributing-provenance)
- [SLSA v1.2 成果物の検証](https://slsa.dev/spec/v1.2/verifying-artifacts)
- [GitHub: reusable workflow によるセキュリティ評価の向上](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/increase-security-rating)
- [GitHub CLI: gh attestation verify](https://cli.github.com/manual/gh_attestation_verify)
