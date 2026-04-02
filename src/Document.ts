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

    setFields(fields: JsonObject) {
        this.fields = fields;
    }

    addFields(fields: JsonObject) {
        this.setFields({ ...this.fields, ...fields });
    }

    getFields() {
        return this.fields;
    }

    getContent() {
        const content = {
            "@context": this.context,
            "type": this.type,
            ...this.fields
        };
        return content;
    }
}
