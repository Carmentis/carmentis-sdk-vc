import type {HolderBinding, HolderBindingInput} from "../core/HolderBinding";
import {carmentisIdentifier, carmentisPublicKeyToJwk, isCarmentisPublicKey} from "../crypto/CarmentisKeys";
import {isSameKey} from "../crypto/jwk";
import type {SignatureVerifier, Signer} from "../crypto/Signer";
import {createJwkVerifier} from "../crypto/WebCryptoKeys";
import type {KeyResolver} from "./KeyResolver";

function isSigner(input: HolderBindingInput): input is Signer {
    return typeof (input as Partial<Signer>).getIdentifier === "function" &&
        typeof (input as Partial<Signer>).sign === "function";
}

/** Normalizes what an issuer receives into the binding written in the credential. */
export async function toHolderBinding(input: HolderBindingInput): Promise<HolderBinding> {
    if (isSigner(input)) return {jwk: await input.getPublicJwk()};
    if (isCarmentisPublicKey(input)) return {jwk: await carmentisPublicKeyToJwk(input)};
    return input;
}

/** Identifier of the holder, when the input names one (used as subject). */
export async function holderIdentifierOf(input: HolderBindingInput): Promise<string | undefined> {
    if (isSigner(input)) return input.getIdentifier();
    if (isCarmentisPublicKey(input)) return carmentisIdentifier(input);
    return "kid" in input ? input.kid : undefined;
}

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
