# Proxy と Phantom Token

[今後の拡張](README.md) · [全体設計](../README.md) · [Credential の管理](../design/credentials.md)

開発端末や Software Factory 上の microVM で AI エージェントを動かすとき、外部サービスの Credential を隔離環境の外に保ちたい場合があります。そこで、外向き通信を管理する基盤に任意の Mitomein Proxy を配置する構成を検討します。

## 直接利用との違い

| 観点 | 直接利用 | Proxy 連携 |
| --- | --- | --- |
| 委譲を受ける主体 | Workload | Workload |
| 実 Credential の受領者 | Workload | Proxy |
| Workload が保持するもの | Provider Credential | Grant に紐付く不透明なトークン |
| 外部サービスに認証情報を提示する主体 | Workload | Proxy |
| 通信の経路 | Workload から外部サービスへ | 隔離環境の外向き通信を Proxy 経由に集約 |

どちらでも、Broker が [委譲の根拠](../design/delegation.md) に基づいて Grant を管理します。Proxy を導入する場合は、Grant に記録された受領者だけが実 Credential を受け取れる必要があります。Workload が直接取得に切り替えられると、隔離の目的を果たせません。

## 信頼境界と処理の分担

```mermaid
flowchart TB
    subgraph Isolated["隔離環境"]
        W["Workload"]
    end
    subgraph Proxy["Mitomein Proxy"]
        E["送信先と通信の検査"]
        T["Phantom Token の照合・交換"]
        I["実 Credential の注入"]
        E --> T --> I
    end
    W -->|"外向き通信"| E
    T <-->|"Grant の確認と取得"| B["Mitomein Broker"]
    I --> S["承認された外部サービス"]
    E -->|"認証情報を伴わない許可済み通信"| N["その他の宛先"]
```

[Phantom Token Pattern](https://curity.io/resources/learn/introspect-with-phantom-token/) を応用し、Workload には参照として使える不透明なトークンを渡します。Proxy がその参照に対応する委譲を確認し、許可された宛先に対して実 Credential を提示します。

外向き通信の制御とトークンの交換は、それぞれの責務を分けて同一のデプロイ単位に収める方針です。取得と注入の間に実 Credential を転送するためのサービス間通信を増やさずに済みます。

## 導入時に決めること

- **発行と検証** — Phantom Token を誰が発行し、どの Workload、Grant、Proxy、送信先に紐付けるか。盗まれた参照の再利用をどう防ぐか。
- **通信経路** — 隔離環境からの直接通信をどこで制御するか。HTTPS の認証情報をどの信頼境界で注入し、クライアントの互換性をどう確かめるか。
- **漏洩の防止** — リダイレクトや宛先変更時の再検証、応答やログからの漏洩防止、Proxy に残る秘密情報の管理をどう行うか。
- **障害と停止** — Proxy や Broker に接続できないときに、実 Credential の直接配布や無許可の通信に切り替わらないことをどう保証するか。

Proxy が扱う実 Credential には引き続き Provider の仕様が適用されます。Proxy を経由した通信の記録や制御と、Provider が発行するトークン自体の利用条件は区別します。
