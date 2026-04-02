import { base58 } from "@scure/base";
import { CanonicalForm } from "./CanonicalForm";
import { JsonObject } from './types';
import {
    Sha256CryptographicHash,
    PublicSignatureKey,
    Ed25519PrivateSignatureKey,
    Utils
} from '@cmts-dev/carmentis-sdk/server';

export class ProofEddsaJcs2022 {
    private creationDate: Date;

    constructor() {
        this.creationDate = new Date;
    }

    setCreationDate(creationDate: Date) {
        this.creationDate = creationDate;
    }

    /**
     * Implements the algorithm described at https://www.w3.org/TR/vc-di-eddsa/#create-proof-eddsa-jcs-2022
     */
    async generateProof(privateKey: Ed25519PrivateSignatureKey, content: JsonObject, extraOptions: JsonObject = {}) {
        const baseProof = {
            type: "DataIntegrityProof",
            cryptosuite: "eddsa-jcs-2022",
            created: this.creationDate.toISOString(),
            proofPurpose: "assertionMethod",
            ...extraOptions
        };

        const signaturePayload = this.getSignaturePayload(content, baseProof);
        const signature = await privateKey.sign(signaturePayload);
        const proofValue = base58.encode(signature);

        const proof = {
            ...baseProof,
            proofValue
        };
        return proof;
    }

    /**
     * Implements the algorithm described at https://www.w3.org/TR/vc-di-eddsa/#verify-proof-eddsa-jcs-2022
     */
    async verifyProof(publicKey: PublicSignatureKey, content: JsonObject) {
        const proof = content.proof;
        if (typeof proof !== "object" || proof === null || Array.isArray(proof)) {
            throw new Error("Field 'proof' is missing or has an invalid type");
        }
        const proofValue = proof.proofValue;
        if (typeof proofValue !== "string") {
            throw new Error("Field 'proof.proofValue' is missing or has an invalid type");
        }
        const signaturePayload = this.getSignaturePayload(content, proof);
        const signature = base58.decode(proofValue);
        const result = publicKey.verify(signaturePayload, signature);
        return result;
    }

    private getSignaturePayload(content: JsonObject, proof: JsonObject) {
console.log('getSignaturePayload', content, proof);
        const hashManager = new Sha256CryptographicHash;

        const canonicalConfig = new CanonicalForm(proof);
        canonicalConfig.removeField("proofValue");
        const configBytes = canonicalConfig.getCanonicalBytes();
        const configHash = hashManager.hash(configBytes);

        const canonicalContent = new CanonicalForm(content);
        canonicalContent.removeField("proof");
        const contentBytes = canonicalContent.getCanonicalBytes();
        const transformedDocumentHash = hashManager.hash(contentBytes);

        return Utils.binaryFrom(configHash, transformedDocumentHash);
    }
}
