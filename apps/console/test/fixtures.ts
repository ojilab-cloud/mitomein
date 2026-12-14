import type { RequestDetail } from "../src/requests/model.js";

// Synthetic UI state fixture. The shared Broker wire fixture is also parsed in requests.test.ts.
export function fixture(): RequestDetail {
  return {
    content: {
      schema: "mitomein-request-content-v1", requestId: "request-1", workload: "workload-1",
      delegator: "human-1", recipient: "workload-1", intent: "Workflow を更新する", environment: "開発端末（自己申告）",
      github: { installationId: 10, organizationId: 20, repositoryIds: [30], permissions: { contents: "write", workflows: "write" } },
      capabilities: [
        { resource: "github:repository:30", operation: "github:contents:write" },
        { resource: "github:repository:30", operation: "github:workflows:write" },
      ],
      approvalExpiresAt: 4102444800, grantExpiresAt: 4102448400,
      maxIssuances: 1, providerMaxDurationSeconds: 3600,
      submission: { idempotencyKey: "retry-key-not-for-display", intent: "Workflow を更新する", environment: "開発端末（自己申告）",
        github: { installationId: 10, organizationId: 20, repositoryIds: [30], permissions: { contents: "write", workflows: "write" } },
        grantDurationSeconds: 3600 },
    },
    contentHash: "a".repeat(43), state: "pending", decision: "require_approval",
    impacts: ["Workflow のジョブが Secrets や外部権限を利用し得ます。実行時の権限は編集権限と異なります。", "Deploy Key や Collaborator によるアクセスはトークン失効後も続き得ます。"],
    resolvedAt: null,
  };
}
