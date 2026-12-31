# DA Phase 2 の提示検査データ

[presentations.json](presentations.json) は、同じ署名付き Assertion を異なる二つの PoP で提示する検査データです。[DA の契約](../../docs/contracts/delegation/authority.html)のうち、製品に未導入のモデルを対象とする実証専用形式です。製品の API、運用時の有効期間、公開 SDK を定めるものではありません。旧 DA の一回交換用データではありません。

## 入力と判定

- `trust` の `iss` と `pub` は事前設定する信頼情報です。`pub` は ML-DSA-65 公開鍵のパディングなし base64url 表現です。`kty=AKP`、`alg=ML-DSA-65` と組み合わせて公開 JWK を作り、RFC 7638 の SHA-256 Thumbprint を `kid` と照合します。`audience`、`url`、`now`、`maxAssertion`、`maxProof`、`skew` は検査時の設定です。時刻・期間は Unix 秒・秒です。
- `method` と `url` を使い、`assertion`、`presenterKey` の順に二つの文字列メンバーだけを持つ JSON オブジェクトを、余分な空白、BOM、末尾改行のない UTF-8 にします。この同一本文を二回使います。各提示では、`contentDigest` を `Content-Digest` として、対応する `proofs` の要素を `Signature-Input` と `Signature` として渡します。
- Assertion は JWS Compact（`typ=da-trial-assertion+jws`）、PoP は RFC 9421（`tag=da-trial-pop`）です。両方とも pure ML-DSA-65、context は空です。PoP はメソッド、URI、送信本文の SHA-256 ダイジェストをカバーします。`keyid` と Assertion の `cnf.jkt` は、本文にある提示公開鍵の JWK Thumbprint と一致する必要があります。nonce はパディングなしの正規 base64url とし、復号後 16 バイト以上です。
- Provider の試験前提は、委譲元が `expected.permission` を現に持ち、暗黙分を含む実効範囲はその一件だけで、Provider 必須承認はないことです。強制する追加条件はありません。新しいリプレイ記録から始め、両方の提示を受理した後、最初の提示をそのまま再送します。最初の二回だけ払い出し、再送は拒否するのが期待結果です。さらに信頼する DA を空にした別の検証者では、最初の提示から拒否します。この入力だけで契約全体への適合は判定できません。

Assertion の `approval` は Mitomein 試験用の拡張です。DA 共通の項目ではなく、Provider 側の必須承認の検証に代わるものでもありません。

## 来歴と再現範囲

Node.js 24.24.0 の `node:crypto` で検査専用の二つの鍵ペアを一度生成し、保存したのは公開鍵と署名済みデータだけです。JWS の署名入力と RFC 9421 の署名基底は、検査対象パッケージを使わず組み立てました。生成時の手順を記したもので、生成プログラムは収録していません。乱数を使うため、値ではなく検査を再現できます。TS の検査は格納済みの値を Web Crypto で検証します。異なる API を使った形式の相互運用検査であり、別の暗号実装や実 Provider の実証ではありません。

リポジトリ内では `pnpm exec vitest run apps/broker/test/delegation-trial.test.ts` で実行できます。拒否ケースはこの検査で生成し、拒否後の払い出し数とリプレイ記録も確かめます。メモリ内のリプレイ検査は、複数プロセスでの共有や再起動時の保護を実証しません。発行・撤回の保存と競合、実際の認証・承認、製品経路は対象外です。
