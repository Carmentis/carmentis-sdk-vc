import { Document } from "./Document";
import { ProofEddsaJcs2022} from "./ProofEddsaJcs2022";
import {
    Ed25519PrivateSignatureKey,
    PublicSignatureKey
} from '@cmts-dev/carmentis-sdk/server';
import {JsonObject} from "./types";

export class VerifiablePresentation extends Document {
    constructor(context: string[], type: string[]) {
        super(context, type);
    }

    static createBlank() {
        const vp = new VerifiablePresentation(
            [
                "https://www.w3.org/ns/credentials/v2"
            ],
            [
                "VerifiablePresentation"
            ]
        );
        return vp;
    }

    static fromSdJwt(sdJwt: string) {
        const vp = VerifiablePresentation.createBlank();
        vp.addFields({
            "verifiableCredential": [{
                "@context": "https://www.w3.org/ns/credentials/v2",
                "id": `data:application/vc+sd-jwt,${sdJwt}`,
                "type": "EnvelopedVerifiableCredential"
            }]
        });
        return vp;
    }

    static fromContent(content: JsonObject) {
        const { context, type, fields } = VerifiablePresentation.getPartsFromContent(content);
        const vp = new VerifiablePresentation(context, type);
        vp.setFields(fields);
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

    async verify(publicKey: PublicSignatureKey) {
        const proofEddsaJcs2022 = new ProofEddsaJcs2022;
        return await proofEddsaJcs2022.verifyProof(publicKey, this.getContent());
    }
}
