import type { DIDResolutionResult } from "did-resolver";
import { IdentifierParser } from "./IdentifierParser";
import * as didJwk from "./didJwk";
import * as didKey from "./didKey";
import * as didWeb from "./didWeb";

export interface IResolvedVerificationKey {
  readonly jwk: Record<string, unknown>;
  readonly kid?: string;
}

export interface IDidResolver {
  resolve(did: string): Promise<DIDResolutionResult>;
  resolveVerificationKey(identifier: string): Promise<IResolvedVerificationKey>;
}

export class DefaultDidResolver implements IDidResolver {
  constructor(private readonly fetchImpl: typeof fetch = globalThis.fetch) {}

  async resolve(did: string): Promise<DIDResolutionResult> {
    const parsed = IdentifierParser.parse(did);

    if (parsed.type !== "did") {
      throw new Error(`Not a DID: ${did}`);
    }

    switch (parsed.method) {
      case "jwk": {
        const jwk = didJwk.resolve(parsed.value);
        return {
          "@context": "https://w3id.org/did-resolution/v1",
          didDocument: { id: did, verificationMethod: [{ id: `${did}#0`, type: "JsonWebKey2020", controller: did, publicKeyJwk: jwk as any }] },
          didDocumentMetadata: {},
          didResolutionMetadata: { contentType: "application/did+ld+json" },
        };
      }
      case "key": {
        const jwk = didKey.resolve(parsed.value);
        return {
          "@context": "https://w3id.org/did-resolution/v1",
          didDocument: { id: did, verificationMethod: [{ id: `${did}#0`, type: "JsonWebKey2020", controller: did, publicKeyJwk: jwk as any }] },
          didDocumentMetadata: {},
          didResolutionMetadata: { contentType: "application/did+ld+json" },
        };
      }
      case "web":
        return await didWeb.resolve(parsed.value, this.fetchImpl);
      default:
        throw new Error(`Unsupported DID method: ${parsed.method}`);
    }
  }

  async resolveVerificationKey(identifier: string): Promise<IResolvedVerificationKey> {
    const parsed = IdentifierParser.parse(identifier);

    if (parsed.type === "did") {
      const result = await this.resolve(identifier);
      if (result.didDocument?.verificationMethod?.[0]) {
        const vm = result.didDocument.verificationMethod[0];
        return {
          jwk: (vm as any).publicKeyJwk || {},
          kid: vm.id,
        };
      }
    }

    throw new Error(`Unable to resolve verification key for: ${identifier}`);
  }
}
