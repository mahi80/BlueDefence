import { test } from "node:test";
import assert from "node:assert/strict";
import { localAuthPermitted } from "../lib/local-auth.ts";

test("development allows local sign-in", () => {
  assert.equal(localAuthPermitted({ NODE_ENV: "development" } as NodeJS.ProcessEnv), true);
});

test("production refuses local sign-in by default", () => {
  assert.equal(localAuthPermitted({ NODE_ENV: "production" } as NodeJS.ProcessEnv), false);
});

test("production allows local sign-in only with the explicit override", () => {
  assert.equal(localAuthPermitted({ NODE_ENV: "production", AEGIS_ALLOW_LOCAL_AUTH: "1" } as NodeJS.ProcessEnv), true);
});

test("OIDC mode never allows local sign-in, even in development", () => {
  assert.equal(localAuthPermitted({ NODE_ENV: "development", AEGIS_AUTH_MODE: "oidc" } as NodeJS.ProcessEnv), false);
});
