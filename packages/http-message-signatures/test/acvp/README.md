# ML-DSA-65 sigVer vectors

Source: [NIST ACVP-Server, commit c719d09ba78c58c8a2083f0967c23fafb2e088bc](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json).

`ml-dsa-65-sigver.json` contains test group 3, the external, pure ML-DSA-65 verification interface. All 15 test cases and their expected outcomes are retained. Only group identification and the case fields `tcId`, `testPassed`, `pk`, `message`, `context`, `signature`, and `reason` are copied. Private-key and unused harness fields are omitted. Cryptographic values and expected outcomes are unchanged.

Three cases accept and twelve reject. All three accepting cases use a nonempty context. The tests exercise the general FIPS 204 verifier with each supplied context, then confirm that the accepting vectors fail with the empty context required by C2SP HTTP signatures. Separate generated-key tests cover successful empty-context HTTP verification and tampering. These vectors do not by themselves provide a positive ACVP empty-context HTTP example.

The upstream [NIST license notice](../../../../fixtures/httpsig/acvp/LICENSE.md), reproduced from the pinned repository's [README License section](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/README.md#license), applies to the imported material, not Mitomein's MIT-0 license. No additional dependency implements the cryptographic primitive: verification uses the runtime Web Crypto API.
