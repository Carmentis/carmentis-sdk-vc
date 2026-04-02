export type JsonField =
    | string
    | number
    | boolean
    | null
    | { [key: string]: JsonField }
    | JsonField[]

export type JsonObject = { [key: string]: JsonField }
