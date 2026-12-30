# Workload Authorization Grant（WAG）の仕様

[外部知識](README.md)

[WAG との連携](../architecture/wag/index.html)と[受け入れ時の制約](../contracts/wag/index.html)が前提にする第三者の仕様を示す。Mitomein が何を採用するかは定めない。

移行元は `docs/extensions/wag.md`（`9fa28f6` 時点。最終変更 2026-12-14、`1803250`）である。移行元は出典を確認した日付を記録していないため、確認日は「記録なし」とする。最終変更日は確認日の代わりにならない。採用時は草案の改訂と、接続先が要求する条件を確認する。

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| 草案の版 | 第 02 版は 2026 年 11 月 2 日公開の Internet-Draft である | [WAG 草案第 02 版](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02) | 記録なし |
| 対象 | Workload が自身の名義でアクセスする場合を対象とする。人や他の主体を代理する権限の伝達は対象外である | 同上 | 記録なし |
| 形式 | 第 02 版の WAG は Bearer 形式である | 同上 | 記録なし |
| 属性と操作の対応 | 発行者の登録時に、どの属性を根拠にどの操作を認めるかを定める | [WAG 草案第 6.2 節](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02#section-6.2) | 記録なし |
| 未解決の論点 | 第 9 節は、所有者の扱い、鍵の所持証明、再提示の拒否を未解決の論点に挙げる | [WAG 草案第 02 版](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02) | 記録なし |
| 提示の基礎 | WAG の提示は JWT Authorization Grant に基づく | [RFC 7523 第 2.1 節](https://www.rfc-editor.org/rfc/rfc7523.html#section-2.1) | 記録なし |
| 宛先 | 宛先の扱いで参照する | [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html) | 記録なし |
| 取得経路の候補 | トークン交換は、Workload が WAG を取得する経路の候補である | [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) | 記録なし |
| 導入の背景 | Anthropic の発表が説明する | [Anthropic の発表](https://claude.com/ja/resources/articles/workload-authorization-grant) | 記録なし |
| 製品固有の条件 | Claude Managed Agents の受け入れ要件が、製品固有の属性と再提示の扱いを説明する | [Claude Managed Agents の受け入れ要件](https://platform.claude.com/docs/ja/managed-agents/accept-workload-authorization-grants) | 記録なし |
