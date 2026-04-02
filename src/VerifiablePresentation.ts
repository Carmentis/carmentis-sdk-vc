import { Document } from "./Document";
import { ProofEddsaJcs2022} from "./ProofEddsaJcs2022";
import {
    Ed25519PrivateSignatureKey, Ed25519PublicSignatureKey
} from '@cmts-dev/carmentis-sdk/server';
import {JsonObject} from "./types";

export class VerifiablePresentation extends Document {
    constructor() {
        super(
            [
                "https://www.w3.org/ns/credentials/v2"
            ],
            [
                "VerifiablePresentation"
            ]
        )
    }

    static fromSdJwt(sdJwt: string) {
        const vp = new VerifiablePresentation();
        vp.addFields({
            "verifiableCredential": [{
                "@context": "https://www.w3.org/ns/credentials/v2",
                "id": `data:application/vc+sd-jwt,${sdJwt}`,
                "type": "EnvelopedVerifiableCredential"
            }]
        });
        return vp;
    }

    async sign(privateKey: Ed25519PrivateSignatureKey, challenge: string, domain: string = "") {
        const options: JsonObject = { challenge };
        if (domain != "") {
            options.domain = domain;
        }
        const proofEddsaJcs2022 = new ProofEddsaJcs2022;
        const proof = await proofEddsaJcs2022.generateProof(
            privateKey,
            this.getContent(),
            options
        );
        this.addFields({ proof });
    }

    async verify(publicKey: Ed25519PublicSignatureKey) {
        const proofEddsaJcs2022 = new ProofEddsaJcs2022;
        return await proofEddsaJcs2022.verifyProof(publicKey, this.getContent());
    }
}
