# Delegation Policy の拡張で参照する仕様

[外部知識](README.md)

[Delegation Policy と委譲証明の拡張](../requirements/policy-extensions/index.html)を検討するときに参照する第三者の仕様を示す。これらの仕様、汎用的な Policy 言語、外部認可サービスの採否は未定であり、採否は[拡張の方向と導入順](../requirements/policy-extensions/index.html#extension-direction)が扱う。

移行元は `docs/extensions/delegation-policy.md`（`9fa28f6` 時点。最終変更 2026-12-28、`cbf170c`）である。移行元は出典を確認した日付を記録していないため、確認日は「記録なし」とする。最終変更日は確認日の代わりにならない。

| 参照先 | 検討する内容 | 確認日 |
| --- | --- | --- |
| [Google Cloud WIF](https://docs.cloud.google.com/iam/docs/workload-identity-federation) | 外部属性の対応付けと、主体の集合に対する権限付与の分離 | 記録なし |
| [NIST SP 800-162](https://csrc.nist.gov/pubs/sp/800/162/upd2/final) | 主体、対象、操作、環境条件の属性評価 | 記録なし |
| [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396.html) | 申請対象と操作の構造化 | 記録なし |
| [OpenID AuthZEN](https://openid.net/specs/authorization-api-1_0.html) | 外部認可サービスとの境界 | 記録なし |
