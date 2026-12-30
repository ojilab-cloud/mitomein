# Workload Identity の連携で参照する仕様

[外部知識](README.md)

[Workload Identity の信頼範囲](../architecture/workload-identity/index.html)が前提にする第三者の仕様を示す。Mitomein が何を採用するかは定めない。

移行元は `docs/extensions/workload-identity.md`（`9fa28f6` 時点。最終変更 2026-12-28、`1adadba`）である。移行元は出典を確認した日付を記録していないため、確認日は「記録なし」とする。最終変更日は確認日の代わりにならない。

## WIMSE の草案

次の文書は検討時点の Internet-Draft である。採用時には改訂差分を確認する。

| 文書 | 扱う内容 | 確認日 |
| --- | --- | --- |
| [Workload Identity Practices 第 09 版](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-workload-identity-practices-09) | 実行基盤の証明と、信頼領域をまたぐ利用 | 記録なし |
| [WIMSE Workload Credentials 第 03 版](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-workload-creds-03) | Workload Identity Token（WIT）と、[RFC 7800](https://www.rfc-editor.org/rfc/rfc7800.html) による公開鍵の紐付け。汎用実装に ES256 対応を求める | 記録なし |
| [WIMSE HTTP Signatures 第 09 版](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-http-signature-09) | [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) を使った鍵の所持証明 | 記録なし |

## Federation と実行基盤の証明

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| トークン交換 | OAuth のトークン交換を定義する。発行者を信頼する条件は導入側に委ねる | [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) | 記録なし |
| Google Cloud の WIF | RFC 8693 の交換方式を使う | [Google Cloud の WIF](https://docs.cloud.google.com/iam/docs/workload-identity-federation) | 記録なし |
| SPIFFE / SPIRE | 実行環境の検証を経て証明を発行する | [SPIFFE の概要](https://spiffe.io/docs/latest/spiffe-about/overview/) | 記録なし |
