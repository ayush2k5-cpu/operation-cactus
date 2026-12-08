import react from "@vitejs/plugin-react";
import { loadEnv } from "vite";
import { defineConfig } from "vitest/config";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, "..", "");
  const backend = `127.0.0.1:${env.API_PORT || 8000}`;
  return {
    plugins: [react()],
    server: {
      proxy: {
        "/api": `http://${backend}`,
        "/ws": { target: `ws://${backend}`, ws: true },
      },
    },
    test: {
      environment: "jsdom",
      setupFiles: ["./src/test/setup.ts"],
    },
  };
});
