# Console

本人が申請と委譲の内容を確認し、判断を Broker に伝える画面です。このディレクトリには、SolidJS の画面、Lit の共通 Drawer、配信用の静的ファイル、画面の検査があります。仕様と検証記録の正本は `docs/` にあり、ここには置きません。

## このディレクトリの構成

| 場所 | 内容 |
| --- | --- |
| [src/Console.tsx](src/Console.tsx)、[src/Layout.tsx](src/Layout.tsx) | 認証状態の確認、画面の切り替え、サイドバーの標準リンク |
| [src/routes.ts](src/routes.ts) | 画面とパスの対応、Navigation API の処理、認証をまたぐ一度限りの復帰 |
| [src/components/drawer/](src/components/drawer/) | 作成・編集・確認に使う共通 Drawer |
| `src/requests/`、`src/authority/`、`src/sessions/`、`src/audit/`、`src/github/`、`src/hyperv/`、`src/webauthn/` | 画面ごとの API クライアント、応答の厳格な解析、表示 |
| [public/_redirects](public/_redirects)、[public/_headers](public/_headers) | 固定パスの内部転送と配信ヘッダー |
| `test/` | Vitest の検査と、実ブラウザを使う検査スクリプト |

## 仕様の参照先

| 知りたいこと | 参照先 |
| --- | --- |
| 全画面に共通する原則（国際化、アクセシビリティ、本人の判断の扱い） | [Console の要件](../../docs/requirements/console/index.html) |
| 画面ごとの操作と失敗時の扱い（Hyper-V の登録画面を含む） | [画面別要件](../../docs/requirements/console/screens.html) |
| Web Standards First、採用技術、Drawer、状態と DOM の所有者 | [Console の構成](../../docs/architecture/console/index.html) |
| 画面と URL、認証をまたぐ復帰、固定パスの配信 | [ルーティング](../../docs/architecture/console/routing.html) |
| Broker との入出力、状態コード、再送の可否 | [Console と Broker の契約](../../docs/contracts/console/index.html) |

## 検査

`pnpm exec vitest run apps/console/test` で画面の単体検査を実行します。実ブラウザを使う検査は、Console のビルド後に個別に実行します。準備、環境変数、出力先は[開発環境と再現手順](../../docs/development/console/index.html)にまとめています。

各検査が判定する範囲と対象外の範囲は [Console の検証](../../docs/verification/console/index.html)が定めます。特定の版と環境での結果は[ブラウザ検証記録](../../docs/evidence/console/browser-verification.md)にあります。Linux 上の WebKit の成功を Safari 実機の確認として扱いません。
