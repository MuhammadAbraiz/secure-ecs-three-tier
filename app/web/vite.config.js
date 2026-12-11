import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: {
    // No source maps in the image: they'd publish the original source.
    sourcemap: false,
  },
  test: { environment: "jsdom" },
});
