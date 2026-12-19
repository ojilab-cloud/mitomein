export interface GithubUserConfig { clientId: string; clientSecret: string }

export function githubUserConfig(input: { clientId?: unknown; clientSecret?: unknown }): GithubUserConfig | undefined {
  return typeof input.clientId === 'string' && input.clientId.trim() !== '' &&
    typeof input.clientSecret === 'string' && input.clientSecret.trim() !== ''
    ? { clientId: input.clientId, clientSecret: input.clientSecret } : undefined;
}
