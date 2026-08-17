import { Credential, type ICredentialIssuerInfo, type ICredentialValidity } from "../../core/Credential";
import type { IClaimsDisclosure, IDisclosedClaim } from "../../core/IClaimsDisclosure";
import { CredentialFormat } from "../../core/CredentialFormat";

export interface IIssuerSignedItem {
  digestId?: number;
  elementIdentifier: string;
  elementValue: unknown;
}

export interface IIssuerNamespaces {
  [namespace: string]: IIssuerSignedItem[];
}

export interface IMDocStructure {
  docType: string;
  issuerSigned: {
    issuerNamespaces?: IIssuerNamespaces;
  };
  deviceSigned?: {
    deviceNamespaces?: Record<string, unknown[]>;
  };
}

/**
 * mDoc (ISO 18013-5) credential implementation.
 * Represents a mobile driver license or identity document (mso_mdoc format per DCQL).
 */
export class MDocCredential extends Credential {
  private readonly _format = CredentialFormat.MSO_MDOC;
  private readonly _raw: Uint8Array;
  private readonly _issuer: ICredentialIssuerInfo;
  private readonly _subjectId?: string;
  private readonly _validity: ICredentialValidity;
  private readonly _claims: IClaimsDisclosure;
  private readonly docType: string;
  private readonly issuerNamespaces: IIssuerNamespaces;
  private readonly deviceNamespaces?: Record<string, unknown[]>;

  get format(): CredentialFormat {
    return this._format;
  }

  get raw(): Uint8Array {
    return this._raw;
  }

  get issuer(): ICredentialIssuerInfo {
    return this._issuer;
  }

  get subjectId(): string | undefined {
    return this._subjectId;
  }

  get validity(): ICredentialValidity {
    return this._validity;
  }

  get claims(): IClaimsDisclosure {
    return this._claims;
  }

  private constructor(
    raw: Uint8Array,
    docType: string,
    issuerNamespaces: IIssuerNamespaces,
    deviceNamespaces: Record<string, unknown[]> | undefined,
    issuer: ICredentialIssuerInfo,
    subjectId: string | undefined,
    validity: ICredentialValidity,
    claims: IClaimsDisclosure
  ) {
    super();
    this._raw = raw;
    this.docType = docType;
    this.issuerNamespaces = issuerNamespaces;
    this.deviceNamespaces = deviceNamespaces;
    this._issuer = issuer;
    this._subjectId = subjectId;
    this._validity = validity;
    this._claims = claims;
  }

  /**
   * Create an mDoc credential from CBOR-encoded bytes.
   * Decodes the CBOR structure and extracts credentials and issuer information.
   */
  static fromCbor(
    cbor: Uint8Array,
    issuer: ICredentialIssuerInfo,
    validity: ICredentialValidity
  ): MDocCredential {
    // TODO: Decode CBOR when @owf/mdoc dependency is available
    // For now, throw an error indicating this feature requires CBOR support
    throw new Error(
      "fromCbor() requires CBOR decoding support - this will be available when @owf/mdoc is integrated"
    );
  }

  /**
   * Create an mDoc credential from decoded CBOR structure.
   * Note: In real usage, CBOR decoding would be done before calling this.
   */
  static fromStructure(
    raw: Uint8Array,
    structure: IMDocStructure,
    issuer: ICredentialIssuerInfo,
    validity: ICredentialValidity
  ): MDocCredential {
    const issuerNamespaces = structure.issuerSigned?.issuerNamespaces || {};
    const claims = MDocCredential.extractClaims(
      issuerNamespaces,
      structure.deviceSigned?.deviceNamespaces
    );

    return new MDocCredential(
      raw,
      structure.docType,
      issuerNamespaces,
      structure.deviceSigned?.deviceNamespaces,
      issuer,
      undefined, // mDoc has no subject ID concept
      validity,
      claims
    );
  }

  /**
   * Get the mDoc document type (e.g., "org.iso.18013.5.1.mDL").
   */
  getDocType(): string {
    return this.docType;
  }

  /**
   * Get all namespaces in this mDoc.
   */
  getNamespaces(): string[] {
    return Object.keys(this.issuerNamespaces);
  }

  /**
   * Get all items in a specific namespace.
   */
  getNamespaceItems(namespace: string): IIssuerSignedItem[] {
    return this.issuerNamespaces[namespace] || [];
  }

  /**
   * Get an element value by namespace and element identifier.
   */
  getElement(namespace: string, elementId: string): unknown | undefined {
    const items = this.getNamespaceItems(namespace);
    const item = items.find((i) => i.elementIdentifier === elementId);
    return item?.elementValue;
  }

  /**
   * Check if an element is disclosed in the current presentation.
   */
  isElementDisclosed(namespace: string, elementId: string): boolean {
    return this.claims.disclosed.some(
      (claim) =>
        claim.path[0] === namespace && claim.path[1] === elementId
    );
  }

  /**
   * Get all disclosed elements organized by namespace.
   */
  getDisclosedByNamespace(): Record<string, Record<string, unknown>> {
    const result: Record<string, Record<string, unknown>> = {};

    this.claims.disclosed.forEach((claim) => {
      const [namespace, elementId] = claim.path;
      if (!result[namespace]) {
        result[namespace] = {};
      }
      (result[namespace] as Record<string, unknown>)[elementId] = claim.value;
    });

    return result;
  }

  /**
   * Get undisclosed elements (from MSO but not revealed).
   */
  getUndisclosedElements(): { namespace: string; elementId: string }[] {
    return this.claims.undisclosedPaths.map((path) => ({
      namespace: path[0],
      elementId: path[1],
    }));
  }

  /**
   * Extract claims from issuer and device namespaces.
   */
  private static extractClaims(
    issuerNamespaces: IIssuerNamespaces,
    deviceNamespaces?: Record<string, unknown[]>
  ): IClaimsDisclosure {
    const disclosed: IDisclosedClaim[] = [];
    const undisclosed: (string[])[] = [];

    // Add issuer namespace items as disclosed
    Object.entries(issuerNamespaces).forEach(([namespace, items]) => {
      items.forEach((item) => {
        disclosed.push({
          path: [namespace, item.elementIdentifier],
          value: item.elementValue,
        });
      });
    });

    // Add device namespace items as disclosed
    if (deviceNamespaces) {
      Object.entries(deviceNamespaces).forEach(([namespace, items]) => {
        (items as Array<{ elementIdentifier?: string; elementValue?: unknown }>).forEach((item, index) => {
          if (item.elementIdentifier) {
            disclosed.push({
              path: [namespace, item.elementIdentifier],
              value: item.elementValue,
            });
          } else {
            disclosed.push({
              path: [namespace, `item_${index}`],
              value: item,
            });
          }
        });
      });
    }

    return {
      disclosed,
      undisclosedPaths: undisclosed,
      toObject: () => {
        const obj: Record<string, unknown> = {};
        disclosed.forEach((claim) => {
          const [namespace, elementId] = claim.path;
          if (!obj[namespace]) {
            obj[namespace] = {};
          }
          (obj[namespace] as Record<string, unknown>)[elementId] = claim.value;
        });
        return obj;
      },
    };
  }
}
