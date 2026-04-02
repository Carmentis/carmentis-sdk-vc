// TODO: complete identifier with height and section index
// e.g. did:carmentis:123456789-3-0
// and optionally a data path:
// e.g. did:carmentis:123456789-3-0-[content.verifiableCredential as base64]
// https://assets.carmentis.io/networks.json

export class Did {
    private chainId:string;
    private identifier:string;

    constructor() {
        this.chainId = "";
        this.identifier = "";
    }

    setChainId(chainId:string) {
        this.chainId = chainId;
    }

    setIdentifier(identifier:string) {
        this.identifier = identifier;
    }

    fromString(value:string) {
        const regex = /^did:carmentis:(\w+)-([a-fA-F\d]{64})$/;
        const match = value.match(regex);
        if (match === null) {
            throw new Error("Not a valid Carmentis DID format");
        }
        this.chainId = match[1];
        this.identifier = match[2];
    }

    toString() {
        return `did:carmentis:${this.chainId}-${this.identifier}`;
    }
}
