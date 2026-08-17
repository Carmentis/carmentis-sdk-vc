export type Identifier =
    | {
        type: "did";
        method: string;
        value: string;
    }
    | {
        type: "url";
        value: string;
    }
    | {
        type: "unknown";
        value: string;
    };

export class IdentifierParser {
    static parse(value: string): Identifier {
        if (value.startsWith("did:")) {
            const [, method, ...rest] = value.split(":");

            return {
                type: "did",
                method,
                value: rest.join(":")
            };
        }

        if (value.startsWith("https://") || value.startsWith("http://")) {
            return {
                type: "url",
                value
            };
        }

        return {
            type: "unknown",
            value
        };
    }
}
