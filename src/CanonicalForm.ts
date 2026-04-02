import { JsonObject } from './types';

export class CanonicalForm {
    private content: JsonObject;

    constructor(content: JsonObject) {
        this.content = content;
    }

    removeField(field: string) {
        const contentWithoutField: JsonObject = {};
        Object.keys(this.content).forEach((key) => {
            if (key != field) {
                contentWithoutField[key] = this.content[key];
            }
        });
        this.content = contentWithoutField;
    }

    getCanonicalBytes(): Uint8Array {
        const canonicalForm = this.getCanonicalForm();
        const encoder = new TextEncoder();
        const bytes = encoder.encode(canonicalForm);
        return bytes;
    }

    getCanonicalForm(): string {
        return this.toCanonicalForm(this.content);
    }

    private toCanonicalForm(value: any): string {
        if (Array.isArray(value)) {
            return `[${value.map(this.toCanonicalForm.bind(this)).join(",")}]`;
        }

        if (value && typeof value === "object") {
            const keys = Object.keys(value).sort();
            return `{${keys.map((key) => {
                return JSON.stringify(key) + ":" + this.toCanonicalForm(value[key])
            }).join(",")}}`;
        }

        if (typeof value === "number" && !isFinite(value)) {
            throw new Error(`the VC contains a non-finite number, which is illegal`);
        }
        return JSON.stringify(value);
    }
}
