import * as v from "valibot";
export const JwtSchema = v.looseObject({
    iss: v.string(),
    sub: v.optional(v.string()),
    aud: v.optional(v.union([v.string(), v.array(v.string())])),
    iat: v.optional(v.number()),
    exp: v.optional(v.number()),
    nbf: v.optional(v.number()),
    jti: v.optional(v.string()),
})
export type Jwt = v.InferOutput<typeof JwtSchema>;