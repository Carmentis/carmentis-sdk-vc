import type { Config } from "jest";

const config: Config = {
  preset: "ts-jest",
  testEnvironment: "node",
  testMatch: ["**/__tests__/**/*.test.ts"],
  setupFiles: ["<rootDir>/jest.setup.ts"],

  transform: {
    '^.+\\.(ts|tsx)?$': 'ts-jest',
    '^.+\\.(js|jsx)$': 'babel-jest',
  },

  transformIgnorePatterns: [
    "node_modules/(?!@scure/base)"
  ],

  moduleNameMapper: {
    "^@cmts-dev/carmentis-sdk$" : "<rootDir>/node_modules/@cmts-dev/carmentis-sdk"
  },
};

export default config;
