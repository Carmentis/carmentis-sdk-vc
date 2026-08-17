export interface IDisclosedClaim {
  readonly path: readonly string[];
  readonly value: unknown;
}

export interface IClaimsDisclosure {
  readonly disclosed: readonly IDisclosedClaim[];
  readonly undisclosedPaths: readonly (readonly string[])[];
  toObject(): Record<string, unknown>;
}
