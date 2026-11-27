import type {Credential} from "../core/Credential";
import {VcError, VcErrorCode} from "../core/errors";
import type {Presentation} from "../core/Presentation";
import type {CredentialFormatHandler} from "./CredentialFormatHandler";
import {JwtVcHandler} from "./jwt-vc/JwtVcHandler";
import {SdJwtVcHandler} from "./sd-jwt-vc/SdJwtVcHandler";

/** The credential formats known to the SDK, and the routing of values to them. */
export class CredentialFormatRegistry {
    /** Registry of the built-in formats: SD-JWT VC and W3C JWT credentials. */
    static default(): CredentialFormatRegistry {
        return new CredentialFormatRegistry([new SdJwtVcHandler(), new JwtVcHandler()]);
    }

    private readonly handlers: CredentialFormatHandler[];

    constructor(handlers: CredentialFormatHandler[]) {
        this.handlers = [...handlers];
    }

    /** A registry that also knows the given handler (tried first). */
    with(handler: CredentialFormatHandler): CredentialFormatRegistry {
        return new CredentialFormatRegistry([handler, ...this.handlers]);
    }

    getHandlers(): CredentialFormatHandler[] {
        return [...this.handlers];
    }

    /** Handler of a credential format (`Credential.getFormat()`). */
    getHandler(format: string): CredentialFormatHandler {
        const handler = this.handlers.find((h) => h.getFormats().includes(format));
        if (!handler) throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, `Unsupported credential format: ${format}`);
        return handler;
    }

    /** Handler answering a DCQL format identifier. */
    getHandlerForDcqlFormat(dcqlFormat: string): CredentialFormatHandler {
        const handler = this.handlers.find((h) => h.getDcqlFormats().includes(dcqlFormat));
        if (!handler) throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, `Unsupported DCQL format: ${dcqlFormat}`);
        return handler;
    }

    /** Parses a credential, detecting its format. */
    async parseCredential(raw: string, format?: string): Promise<Credential> {
        const handler = format ? this.getHandler(format) : this.handlers.find((h) => h.isCredential(raw));
        if (!handler) throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, "Unrecognized credential format");
        return handler.parseCredential(raw);
    }

    /** Parses a presentation, detecting its format. */
    async parsePresentation(raw: string, format?: string): Promise<Presentation> {
        const handler = format ? this.getHandler(format) : this.handlers.find((h) => h.isPresentation(raw));
        if (!handler) throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, "Unrecognized presentation format");
        return handler.parsePresentation(raw);
    }
}
