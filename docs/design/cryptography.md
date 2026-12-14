# 暗号方式と鍵の管理

[全体設計](../README.md) · [詳細設計](README.md) · [Workload の認証](workload.md)

署名方式は検証する相手との境界ごとに選びます。CLI と Broker の両方を管理できる区間では、初期設計から耐量子署名を採用します。外部サービスとの接続では、それぞれが受け付ける方式を当該接続の中に限定します。

## 署名の用途と信頼する鍵

| 用途 | 方式 | 検証側が信頼する鍵 |
| --- | --- | --- |
| Workload から Broker への要求 | ML-DSA-65 | Broker がセッションに紐付けた公開鍵 |
| Human の OIDC 認証 | OP ごとに許可した方式 | 信頼する発行者の公開鍵集合 |
| Broker から GitHub への App 認証 | RS256 | GitHub App に登録された鍵 |

GitHub App の秘密鍵が漏れれば、Mitomein の承認経路を通らずに App の権限を使われる可能性があります。Workload の署名を強化しても、このリスクは残ります。App に付与する権限と秘密鍵を扱える主体を絞り、鍵の交換と緊急停止を可能にします。

## Workload の署名規格

| 関心事 | 採用する規格と範囲 |
| --- | --- |
| 署名対象の構築 | [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) に従う HTTP 要求署名 |
| 署名とパラメーターの表現 | [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html) の Structured Fields |
| 本文の完全性 | [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) の SHA-256 |
| 電子署名 | [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) の ML-DSA-65 |
| HTTP 署名への適用 | [IANA 登録](https://www.iana.org/assignments/http-message-signature)に対応する [C2SP httpsig-pq v1.0.1](https://github.com/C2SP/C2SP/blob/httpsig-pq/v1.0.1/httpsig-pq.md) |
| 公開鍵の表現と識別 | [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) の AKP と [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) の JWK Thumbprint |

HTTP 署名の組み立てと検証には共通の規格を利用し、何を署名対象として必須にするか、何を再送として拒否するかは Broker が決めます。鍵の識別子は登録済みの鍵を選ぶために使います。MVP でセッション鍵を信頼する根拠は、[Delegator の認証と鍵の所持確認](workload.md)にあります。

将来、実行基盤が署名した証明を受け入れる場合、発行者の署名を検証する鍵と、Workload の要求署名を検証する鍵は別々に管理します。発行者の署名を検証しただけでは、要求の送信者が Workload の秘密鍵を使えるかは分かりません。[両者を結び付ける条件](../extensions/workload-identity.md)を接続方式ごとに定めます。

## 導入前の検証

[Workers の Web Crypto API](https://developers.cloudflare.com/changelog/post/2026-09-28-webcrypto-modern-algorithms/) は ML-DSA に対応しています。対象 API は仕様変更の可能性があるため、必要な互換性設定と操作の対応状況を実行環境で確認します。

Rust 側の署名部品には fips204 を採用し、[候補の比較と公開ベクターでの検証](../mvp/engineering.md#rust-の-http-署名)を記録しています。CLI と Broker への接続は未実装です。公開テストベクターに加え、CLI が署名した要求を実際の Worker が検証できること、改変した本文や異なる鍵を拒否することを MVP の条件とします。暗号プリミティブは検証された既存の実装を使います。

## 方式の移行と停止

署名の検証側が、鍵ごとに許可した方式だけを受け付けます。要求側の指定による方式の切り替えや、検証失敗時に弱い方式を再試行する動作を防ぎます。

鍵の交換、方式の停止、影響するセッションの終了を個別に判断できるようにします。移行期間に複数の署名を要求する場合は、必要な署名の組み合わせと移行の終了条件を先に定めます。

耐量子性の評価は署名、通信経路、外部 IdP、外部サービスごとに行います。Workload の要求署名を ML-DSA に移行しても、システム全体が同じ耐性を持つとは限りません。
