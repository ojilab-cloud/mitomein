# @mitomein/structured-fields

HTTP の Structured Field Values（[RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html)）を解析し、直列化する標準パッケージ。

## 提供する範囲

公開 API は [src/index.ts](src/index.ts) が export し、型と関数は [src/structured-fields.ts](src/structured-fields.ts) が定義する。

- `parseList`、`parseDictionary`、`parseItem` は、フィールド値を RFC 9651 §4.2 の手順で解析する。Date と Display String を含むすべての Bare Item を扱う。解析できない値は `StructuredFieldError` になる。
- `serializeList`、`serializeDictionary`、`serializeItem`、`serializeInnerList` は、§4.1 の手順で正規形に直列化する。直列化できない値は `StructuredFieldError` になる。
- 解析結果は読み取り専用の型で表す。Dictionary と Parameters は順序を保つ組の配列である。

RFC が失敗ではなく回復を指示する箇所では、解析器は RFC のとおりに回復する。対象は、Dictionary キーの重複、パラメーターキーの重複、Byte Sequence のパディングの過不足、ゼロでないパディングビットである。重複したキーは最初の位置に最後の値を残す。回復は `ParseOptions` の `onRecovery` へ入力順に通知する。通知の内容は `Recovery` 型が定義する。

## 保証しない範囲

解析器は回復した入力を拒否しない。重複や非正規の表記を受け入れない呼び出し側は、`onRecovery` で拒否を決める。Broker の[要求署名の検証](../../apps/broker/src/http/signature.ts)は、通知された回復をすべて拒否する。

複数行で受信したフィールドは、呼び出し側がコンマと半角空白で連結してから渡す。フィールドを List、Dictionary、Item のどれとして解析するかと、メンバーやパラメーターの意味は呼び出し側が決める。

## 依存と利用元

実行時の依存はない。`@mitomein/http-message-signatures` と Broker（`apps/broker`）が利用する。

`package.json` の `mitomein.kind` は `standard` である。標準パッケージは、ほかの標準パッケージと Web 標準 API にだけ依存する。この方針は[標準規格の実装を共有する範囲](../../docs/architecture/platform/index.html#shared-standard-packages)が定める。[依存境界検査](../../scripts/check-boundaries.mjs)は、実行時依存が workspace 内の標準パッケージに限られることと、`src` が宣言した依存の外やテストコードを import しないことを確認する。`src` の型検査は ES2024 と WebWorker の型定義だけを読み込む。

## 検証

[test/httpwg.test.ts](test/httpwg.test.ts) は、[HTTP WG の structured-field-tests](https://github.com/httpwg/structured-field-tests/tree/10781e4a59c387853c900cc06cdd8a3fd7ae4134) の全ケースを実行する。解析のケースでは、期待値との一致と正規形への再直列化を確認する。`must_fail` のケースは失敗を要求し、`can_fail` のケースは失敗を許容する。`serialisation-tests` のケースでは、期待値からの直列化または失敗を確認する。

[test/structured-fields.test.ts](test/structured-fields.test.ts) は、RFC 9421 の `Signature-Input` メンバーの解析、RFC 9651 が許す空白、4 種類の回復の通知、`serializeInnerList` による正規形への直列化を確認する。

リポジトリのルートで `pnpm exec vitest run packages/structured-fields/test` と `pnpm --filter @mitomein/structured-fields run typecheck` を実行する。準備と共通検査は[開発手順](../../CONTRIBUTING.md)に従う。標準パッケージを横断する検査の範囲は[標準パッケージの検査](../../docs/verification/testing/local-checks.html#standard-packages)が定める。

## 第三者の素材

`test/httpwg/` の JSON 24 件と `LICENSE.md` は、HTTP WG の structured-field-tests のコミット `10781e4a59c387853c900cc06cdd8a3fd7ae4134` から変更せずに複製したものである。2026-12-30 に、25 ファイルすべてが同じコミットの原本とバイト単位で一致することを確認した。原本のうち README、生成スクリプト、スキーマは複製していない。

これらのテストベクターには[同梱のライセンスと著作権表示](test/httpwg/LICENSE.md)が適用される。ベクターと表示は書き換えない。

## 来歴

[OJILab IdP の固定コミット](https://github.com/ojilab-cloud/idp/tree/73f09dfac57a112c7f49d2728b6392663a29819a/packages/structured-fields)から、RFC 9651 の実装、HTTP WG のベクターとライセンス、既存テストを変更せずに取り込んだ。変更したのは `package.json` の名前空間、分類用メタデータ、ライセンス表記と、共通設定を継承する `tsconfig.json` だけである。
