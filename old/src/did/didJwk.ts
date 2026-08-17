import { JwkParser } from "./JwkParser";

export function resolve(methodSpecificId: string): Record<string, unknown> {
  return JwkParser.parse(methodSpecificId);
}
