import {JsonObject} from "./types";

export class Document {
    private fields: JsonObject;
    private context: string[];
    private type: string[];

    constructor(context: string[], type: string[]) {
        this.context = context;
        this.type = type;
        this.fields = {};
    }

    static getPartsFromContent(content: JsonObject) {
        const context = content["@context"];
        if (!Array.isArray(context) || context.some((v) => typeof v != "string")) {
            throw new Error("This document does not include a valid '@context' field");
        }
        const type = content.type;
        if (!Array.isArray(type) || type.some((v) => typeof v != "string")) {
            throw new Error("This document does not include a valid 'type' field");
        }
        const fields: JsonObject = {};
        Object.keys(content).forEach((key) => {
            if (key != "@context" && key != "type") {
                fields[key] = content[key];
            }
        })
        return {
            context: context as string[],
            type: type as string[],
            fields
        };
    }

    setFields(fields: JsonObject) {
        this.fields = fields;
    }

    addFields(fields: JsonObject) {
        this.setFields({ ...this.fields, ...fields });
    }

    getFields() {
        return this.fields;
    }

    getContent(): JsonObject {
        const content = {
            "@context": this.context,
            "type": this.type,
            ...this.fields
        };
        return content;
    }
}
