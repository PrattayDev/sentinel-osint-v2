import { mergeConfig, defineConfig } from "vitest/config";
import base from "./vitest.config";

const config = mergeConfig(base, defineConfig({ test: { retry: 2 } }));
config.test!.include = ["tests/live/**/*.test.ts"];
config.test!.exclude = ["node_modules/**"];

export default config;
