import type {HolderBinding} from "../core/HolderBinding";
import {isSameKey} from "../crypto/jwk";
import type {SignatureVerifier, Signer} from "../crypto/Signer";
import {createJwkVerifier} from "../crypto/WebCryptoKeys";
import type {KeyResolver} from "./KeyResolver";

/** Verifier of the key a credential is bound to. */
export async function resolveHolderBinding(binding: HolderBinding, resolver: KeyResolver): Promise<SignatureVerifier> {
    if ("jwk" in binding) return createJwkVerifier(binding.jwk);
    return resolver.resolve(binding.kid);
}

/** Whether the signer owns the key a credential is bound to. */
export async function isBoundTo(signer: Signer, binding: HolderBinding): Promise<boolean> {
    if ("jwk" in binding) return isSameKey(await signer.getPublicJwk(), binding.jwk);
    if (binding.kid === (await signer.getIdentifier())) return true;
    return binding.kid === (await signer.getKeyId());
}
