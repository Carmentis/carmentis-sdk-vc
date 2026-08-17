import { describe, it, expect } from "vitest";
import { IdentifierParser } from "../../../src/old/did/IdentifierParser";

describe("IdentifierParser", () => {
  it("should parse a DID", () => {
    const result = IdentifierParser.parse("did:jwk:eyJ...");
    expect(result).toEqual({
      type: "did",
      method: "jwk",
      value: "eyJ...",
    });
  });

  it("should parse a DID with multiple colons in value", () => {
    const result = IdentifierParser.parse("did:key:z6MkhaXg...#key-1");
    expect(result).toEqual({
      type: "did",
      method: "key",
      value: "z6MkhaXg...#key-1",
    });
  });

  it("should parse an HTTPS URL", () => {
    const result = IdentifierParser.parse("https://example.com/.well-known/did.json");
    expect(result).toEqual({
      type: "url",
      value: "https://example.com/.well-known/did.json",
    });
  });

  it("should parse an HTTP URL", () => {
    const result = IdentifierParser.parse("http://example.com/did");
    expect(result).toEqual({
      type: "url",
      value: "http://example.com/did",
    });
  });

  it("should parse unknown identifiers", () => {
    const result = IdentifierParser.parse("unknown");
    expect(result).toEqual({
      type: "unknown",
      value: "unknown",
    });
  });
});
