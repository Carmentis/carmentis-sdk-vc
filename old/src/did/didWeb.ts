import type { DIDResolutionResult } from "did-resolver";

export async function resolve(
  methodSpecificId: string,
  fetchImpl: typeof fetch = globalThis.fetch
): Promise<DIDResolutionResult> {
  const parts = methodSpecificId.split(":");
  const domain = parts[0];
  const pathParts = parts.slice(1);

  let url: string;
  if (pathParts.length === 0) {
    url = `https://${domain}/.well-known/did.json`;
  } else {
    url = `https://${domain}/${pathParts.join("/")}`;
    if (!url.endsWith("/did.json")) {
      url += "/did.json";
    }
  }

  const response = await fetchImpl(url);
  if (!response.ok) {
    throw new Error(`Failed to fetch DID document from ${url}: ${response.status}`);
  }

  const didDocument = await response.json();

  return {
    "@context": "https://w3id.org/did-resolution/v1",
    didDocument,
    didDocumentMetadata: {},
    didResolutionMetadata: { contentType: "application/did+ld+json" },
  };
}
