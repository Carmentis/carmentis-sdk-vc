
import { JwtW3cPresentationPayload } from "./JwtW3cPresentationPayload";
import { W3cVerifiablePresentation } from "./W3cVerifiablePresentation";
import {IPresentation} from "../../core/IPresentation";
import {Claim} from "../../core/Claim";

export class JwtW3cPresentation implements IPresentation {
  private readonly raw: string;
  private readonly payload: JwtW3cPresentationPayload;
  private readonly disclosedClaims: Claim[];

  constructor(
    raw: string,
    payload: JwtW3cPresentationPayload,
    disclosedClaims: Claim[]
  ) {
    this.raw = raw;
    this.payload = payload;
    this.disclosedClaims = disclosedClaims;
  }

  getFormat() {
    return "jwt_vc_json" as const;
  }

  serialize(): string {
    return this.raw;
  }

  getDisclosedClaims(): Claim[] {
    return this.disclosedClaims;
  }

  getVerifiablePresentation(): W3cVerifiablePresentation {
    return this.payload.vp;
  }

  getPayload(): JwtW3cPresentationPayload {
    return this.payload;
  }
}
