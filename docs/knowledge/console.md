# Console の配信とルーティングに関する第三者の仕様

[外部知識の索引](README.md) · [Console のルーティング](../architecture/console/routing.html)

Console の配信方式とルーティング方式を選ぶときに参照した、第三者の製品と仕様の記述をまとめる。元の記述は 2026-12-27 のコミット `03927b8` で追加した。各資料を確認した日付は、元の記述に残っていない。利用する前に出典の現行版を確認する。

## Cloudflare Workers の静的アセット配信

- [SPA 配信](https://developers.cloudflare.com/workers/static-assets/routing/single-page-application/)では、静的なファイルに一致しないナビゲーションにもトップページを返せる。現行の互換日付では、設定次第で Worker より静的な配信が優先される。
- [内部転送](https://developers.cloudflare.com/workers/static-assets/redirects/)では、`_redirects` に列挙したパスに対して、アドレスバーのパスを変えずに別のパスの内容を返せる。

ローカルの Miniflare で SPA 配信だけを有効にした結果は、上記の説明から期待した動作と異なった。結果は[配信方式の比較記録](../evidence/console/routing.md#ローカルの-worker-での比較)にある。

## Navigation API の対応状況

[MDN の互換性データ](https://github.com/mdn/browser-compat-data/blob/main/api/Navigation.json)では、navigate イベントの対応開始は Chrome 102、Firefox 147、Safari 26.2 である。これは互換性データの記載であり、Console の画面遷移を各ブラウザで確認した結果ではない。仕様の説明は [Navigation API](https://developer.mozilla.org/en-US/docs/Web/API/Navigation_API) と [URLPattern](https://developer.mozilla.org/en-US/docs/Web/API/URLPattern) にある。

## Solid Router のリンク処理

[Solid Router](https://github.com/solidjs/solid-router) 2.0.1 は、[通常のリンクを処理する範囲](https://www.npmjs.com/package/@solidjs/router/v/2.0.1)を設定で変えられる。`explicitLinks` を有効にすると、`link` 属性を付けたリンクだけを処理する。既定設定と明示指定を Console の条件で比べた結果は[ブラウザでの比較](../evidence/console/routing.md#ブラウザでの比較)にある。
