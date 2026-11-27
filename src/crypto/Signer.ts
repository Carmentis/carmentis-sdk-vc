import type {JWK} from "jose";

/**
 * Signs raw bytes with a private key.
 *
 * A signer only knows how to sign: how the signed bytes are built (JWS
 * signing input, KB-JWT, COSE structure...) is the job of the encoders
 * (`Jws`, the SD-JWT adapter...). The same signer is therefore usable
 * for every credential format.
 */
export interface Signer {
    /** JOSE algorithm of the produced signatures (`ES256K`, `ES256`, `EdDSA`...). */
    getAlgorithm(): string;

    /**
     * Identifier of the key owner, used as `iss` / `holder` / subject id:
     * a Carmentis identity (`sig:secp256k1:pk:...`) for Carmentis keys,
     * a `did:jwk` for the other keys.
     */
    getIdentifier(): Promise<string>;

    /**
     * Key id to put in the JWS header (`kid`), when the identifier
     * scheme defines one (`did:jwk:...#0`).
     */
    getKeyId(): Promise<string | undefined>;

    /** The public key as a JWK, used for holder binding (`cnf.jwk`). */
    getPublicJwk(): Promise<JWK>;

    /** Verifier of the signatures produced by this signer. */
    getVerifier(): Promise<SignatureVerifier>;

    /** Signs the given bytes, returning the signature in its JOSE encoding. */
    sign(data: Uint8Array): Promise<Uint8Array>;
}

/** Verifies signatures produced with a given public key. */
export interface SignatureVerifier {
    /**
     * Whether the key can verify signatures of the given JOSE algorithm.
     * Verifying with an algorithm the key was not made for is refused,
     * to prevent algorithm confusion attacks.
     */
    isSupportingAlgorithm(algorithm: string): boolean;

    /** The public key as a JWK, used to compare holder keys. */
    getPublicJwk(): Promise<JWK>;

    verify(algorithm: string, data: Uint8Array, signature: Uint8Array): Promise<boolean>;
}
