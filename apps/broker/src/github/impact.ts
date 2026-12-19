import { isSupportedPermissionLevel, type PermissionLevel } from './scope.js';

/** Display-only consequences, never authorization evidence or part of the content hash. */
const impacts: Readonly<Record<string, { read: string; write?: string }>> = {
  metadata: { read: 'Metadata: リポジトリの基本情報を参照できます。' },
  checks: { read: 'Checks: チェックの実行と結果を参照できます。' },
  statuses: { read: 'Commit statuses: コミットの状態を参照できます。' },
  contents: {
    read: 'Contents: コードとファイルを参照できます。',
    write: 'Contents: ファイルの更新・削除、参照先の変更、Push・マージ、リリースの作成・更新が可能です。既存 Workflow が実行するコードも変更でき、ジョブが利用する権限に影響します。',
  },
  pull_requests: { read: 'Pull requests: PR を参照できます。', write: 'Pull requests: PR の作成・更新、レビューが可能です。マージには Contents の書き込みも必要です。' },
  issues: { read: 'Issues: Issue を参照できます。', write: 'Issues: Issue、コメント、ラベル、担当者を変更できます。' },
  actions: {
    read: 'Actions: Workflow の実行結果や成果物を参照できます。',
    write: 'Actions: 既存 Workflow の実行・再実行、Workflow の無効化、成果物の削除が可能です。再実行には初回の起動者の権限と当時のコミット・参照が使われます。ジョブが使う Secrets、外部サービスの権限、Runner の環境は、このトークンの権限とは別です。',
  },
  workflows: {
    read: 'Workflows: Workflow の参照。',
    write: 'Workflows: Workflow ファイルの作成・変更・削除が可能です。Git 経由の編集には Contents の書き込みも必要です。将来のジョブが Secrets、外部サービスの権限、Runner の環境を利用する実行経路を変更できます。このトークン自体に Secrets 管理や Runner 登録の権限が付くことを意味しません。特定の差分や一回の Push に用途を限定する保証はありません。',
  },
  administration: {
    read: 'Administration: リポジトリの管理設定を参照できます。',
    write: 'Administration: リポジトリ設定、削除、Deploy Key の登録、Collaborator の追加、ブランチ保護・Rulesets、Actions の許可設定、Self-hosted Runner の登録が可能です。鍵やアクセス権を追加すると、トークン失効後も別の手段でアクセスが続き得ます（T14）。',
  },
  organization_administration: { read: 'Organization Administration: 組織設定を参照できます。', write: 'Organization Administration: 組織設定、既定のアクセス権、Rulesets、Actions の利用ポリシーの変更と組織の削除が可能です。' },
  members: { read: 'Members: 組織メンバーとチームを参照できます。', write: 'Members: 組織メンバーとチームを管理できます。追加したアクセス権はトークン失効後も残り得ます（T14）。' },
  secrets: { read: 'Secrets: リポジトリの Actions Secrets の管理情報を参照できます。', write: 'Secrets: リポジトリの Actions Secrets を登録・更新・削除できます。' },
  organization_secrets: { read: 'Organization Secrets: 組織の Actions Secrets の管理情報を参照できます。', write: 'Organization Secrets: 組織の Actions Secrets を登録・更新・削除できます。' },
  repository_hooks: { read: 'Webhooks: リポジトリの Webhook 設定を参照できます。', write: 'Webhooks: リポジトリのイベント送信先や購読対象を変更できます。' },
  organization_hooks: { read: 'Organization Webhooks: 組織の Webhook 設定を参照できます。', write: 'Organization Webhooks: 組織のイベント送信先や購読対象を変更できます。' },
  organization_self_hosted_runners: { read: 'Self-hosted Runners: 組織の Runner を参照できます。', write: 'Self-hosted Runners: 組織の Runner を登録・管理できます。ジョブが Runner の環境を利用し得ます。' },
};

export function githubImpacts(permissions: Readonly<Record<string, PermissionLevel>>): string[] {
  const result: string[] = [];
  for (const name of Object.keys(permissions).sort()) {
    const level = permissions[name];
    if (!isSupportedPermissionLevel(name, level) || !Object.hasOwn(impacts, name) || !impacts[name]![level]) {
      throw new Error('Unsupported permission in approval content');
    }
    result.push(impacts[name]![level]!);
    if (name.startsWith('organization_') || name === 'members') {
      result.push(`${name}: 組織権限の効力は、指定したリポジトリだけには限定されません。`);
    }
  }
  return result;
}
