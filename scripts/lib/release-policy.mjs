import assert from 'node:assert/strict';

// Only call this on JSON returned by a SUCCESSFUL gh attestation verify.
// A decoded bundle or arbitrary JSON is not evidence of a valid signature.
export function verifyPolicy(results, policy, source, digest, signer) {
  assert.match(source, /^[a-f0-9]{40}$/);
  assert.match(digest, /^[a-f0-9]{64}$/);
  assert.ok(policy.allowedSignerDigests.includes(signer));
  assert.ok(Array.isArray(results) && results.length > 0);
  const repository = `https://github.com/${policy.repository}`;
  const config = `${repository}/${policy.buildConfigPath}@${policy.sourceRef}`;
  assert.ok(results.some(result => {
    try {
      const v = result.verificationResult;
      const e = v.signature.certificate;
      for (const [key, value] of Object.entries({
        issuer: 'https://token.actions.githubusercontent.com',
        sourceRepositoryURI: repository,
        sourceRepositoryDigest: source,
        sourceRepositoryRef: policy.sourceRef,
        buildSignerURI: `https://github.com/${policy.signerWorkflow}@${signer}`,
        buildSignerDigest: signer,
        buildConfigURI: config,
        buildConfigDigest: source,
        buildTrigger: policy.buildTrigger,
        runnerEnvironment: 'github-hosted',
        sourceRepositoryVisibilityAtSigning: 'public',
      })) assert.equal(e[key], value, key);
      assert.ok(v.verifiedTimestamps?.length > 0);
      const s = v.statement;
      assert.equal(s._type, 'https://in-toto.io/Statement/v1');
      assert.equal(s.predicateType, policy.predicateType);
      assert.deepEqual(s.subject, [{ name: 'release.tar', digest: { sha256: digest } }]);
      assert.equal(s.predicate.buildDefinition.buildType, 'https://actions.github.io/buildtypes/workflow/v1');
      assert.deepEqual(s.predicate.buildDefinition.externalParameters, {
        workflow: { repository, ref: policy.sourceRef, path: policy.buildConfigPath },
      });
      return true;
    } catch { return false; }
  }), 'No verified attestation satisfies the release policy');
}
