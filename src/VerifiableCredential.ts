import { Document } from './Document';
import { ProofEddsaJcs2022} from './ProofEddsaJcs2022';
import {
    Ed25519PrivateSignatureKey,
    Ed25519PublicSignatureKey
} from '@cmts-dev/carmentis-sdk/server';

export class VerifiableCredential extends Document {
    constructor() {
        super(
            [
                "https://www.w3.org/ns/credentials/v2",
                "https://w3id.org/security/data-integrity/v1",
                "https://w3id.org/security/suites/eddsa-jcs-2022/v1"
            ],
            [
                "VerifiableCredential"
            ]
        );
    }

    async sign(privateKey: Ed25519PrivateSignatureKey) {
        const proofEddsaJcs2022 = new ProofEddsaJcs2022;
        const proof = await proofEddsaJcs2022.generateProof(
            privateKey,
            this.getContent()
        );
        this.addFields({ proof });
    }

    async verify(publicKey: Ed25519PublicSignatureKey) {
        const proofEddsaJcs2022 = new ProofEddsaJcs2022;
        return await proofEddsaJcs2022.verifyProof(publicKey, this.getContent());
    }
}
