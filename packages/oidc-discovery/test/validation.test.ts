import { describe, expect, it } from "vitest";
import { InvalidProviderMetadataError, openIdConfigurationUrl, parseProviderMetadata } from "../src/index.js";

const issuer = "https://example.com/issuer";
const metadata = {
  issuer,
  authorization_endpoint: `${issuer}/authorize`,
  token_endpoint: `${issuer}/token`,
  jwks_uri: `${issuer}/jwks`,
  response_types_supported: ["code"],
  subject_types_supported: ["public"],
  id_token_signing_alg_values_supported: ["RS256"],
};

describe("Discovery metadata validation", () => {
  it("accepts required fields, optional fields and unknown extensions", () => {
    const document = { ...metadata, claims_supported: ["sub"], claims_parameter_supported: false, extension: { value: 1 } };
    expect(parseProviderMetadata(document, issuer)).toEqual(document);
  });

  it("does not require the token endpoint for implicit-only providers", () => {
    const { token_endpoint: _tokenEndpoint, ...document } = metadata;
    expect(parseProviderMetadata(document, issuer)).toEqual(document);
  });

  it.each([null, [], "metadata", {}, { ...metadata, issuer: 1 }, { ...metadata, jwks_uri: null },
    { ...metadata, response_types_supported: "code" }, { ...metadata, subject_types_supported: [1] },
    { ...metadata, id_token_signing_alg_values_supported: null }, { ...metadata, token_endpoint: undefined },
    { ...metadata, code_challenge_methods_supported: [false] }, { ...metadata, request_parameter_supported: "true" },
    { ...metadata, service_documentation: 1 }, { ...metadata, jwks_uri: "http://example.com/jwks" },
    { ...metadata, authorization_endpoint: "/authorize" }, { ...metadata, token_endpoint: "https://" },
    { ...metadata, jwks_uri: "https://user:password@example.com/jwks" },
    { ...metadata, jwks_uri: "https://example.com/jwks#fragment" },
  ])("rejects malformed metadata %#", (document) => {
    expect(() => parseProviderMetadata(document, issuer)).toThrow(InvalidProviderMetadataError);
  });

  it.each(["https://other.example/issuer", `${issuer}/`, "https://EXAMPLE.com/issuer", "https://example.com:443/issuer"])(
    "compares issuer identifiers exactly, without URL normalization: %s", (actual) => {
      expect(() => parseProviderMetadata({ ...metadata, issuer: actual }, issuer)).toThrow("issuer does not match");
    },
  );

  it.each(["http://example.com", "https://", "not a URL", "https://example.com?", "https://example.com#", "https://user@example.com", " https://example.com"])(
    "rejects an invalid expected issuer before using it: %s", (invalid) => {
      expect(() => openIdConfigurationUrl(invalid)).toThrow(InvalidProviderMetadataError);
      expect(() => parseProviderMetadata(metadata, invalid)).toThrow(InvalidProviderMetadataError);
    },
  );
});
