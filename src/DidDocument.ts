import { JsonObject } from './types';

export class DidDocument {
    private content: JsonObject;

    constructor(id: string) {
        this.content = {
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/data-integrity/v1",
                "https://w3id.org/security/suites/eddsa-jcs-2022/v1"
            ],
            "id": id
        };
    }

    setContent(content: JsonObject) {
        this.content = content;
    }

    addContent(content: JsonObject) {
        this.setContent({ ...this.content, ...content });
    }

    getContent() {
        return this.content;
    }
}
