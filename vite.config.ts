import { defineConfig } from "vite";
import dts from "vite-plugin-dts";
import {resolve} from "node:path";

export default defineConfig({
  build: {
    lib: {
      entry: resolve(import.meta.dirname, 'src/index.ts'),
      name: "CarmentisJsonRpc",
      fileName: (format: string) => `carmentis-sdk-vc.${format}`,
      formats: ["cjs", "es"],
    },
    sourcemap: true,
  },
  plugins: [
    dts({  rollupTypes: true, exclude: ['src/__tests__/*'] }),
  ],
});
