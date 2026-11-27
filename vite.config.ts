import {resolve} from "node:path";
import {defineConfig} from "vite";
import dts from "vite-plugin-dts";
import pkg from "./package.json" with {type: "json"};

// dependencies are not bundled: the consumer installs them once, which
// keeps the bundle small and avoids duplicated copies (e.g. of the
// Carmentis SDK core)
const dependencies = Object.keys(pkg.dependencies ?? {});
const isExternal = (id: string) => dependencies.some((dep) => id === dep || id.startsWith(`${dep}/`));

export default defineConfig({
    plugins: [
        dts({entryRoot: "src", include: ["src"], tsconfigPath: "./tsconfig.build.json"}),
    ],
    build: {
        target: "es2022",
        lib: {
            entry: resolve(import.meta.dirname, "src/index.ts"),
            formats: ["es", "cjs"],
            fileName: (format) => `carmentis-sdk-vc.${format === "es" ? "js" : "cjs"}`,
        },
        rollupOptions: {external: isExternal},
        sourcemap: true,
    },
});
