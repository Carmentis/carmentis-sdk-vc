import { ClaimFilter } from "./ClaimFilter";

/**
 * What the verifier is asking for in an OID4VP-style presentation:
 * a challenge/audience to bind the proof to, and which claims to
 * disclose from which credential. DCQL matching (`ICredentialsMatching`)
 * decides *which* credentials satisfy a query; this carries the
 * follow-up decision of *which claims* to actually disclose per
 * credential, which was otherwise lost between matching and presenting.
 */
export interface IPresentationRequest {
  nonce: string;
  audience: string;
  disclosedClaims: ClaimFilter[];
}
