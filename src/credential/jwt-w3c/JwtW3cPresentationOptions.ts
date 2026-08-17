export interface JwtW3cPresentationOptions {
  holder?: string;
  presentationId?: string;
  type?: string | string[];
  context?: string | (string | Record<string, unknown>)[];
}
