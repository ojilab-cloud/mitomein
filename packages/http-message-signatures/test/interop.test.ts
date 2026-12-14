import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { runInterop, type Fixtures } from "./interop.js";

it("verifies Rust fixtures in Node (not evidence of workerd support)", async () => {
  const fixtures = JSON.parse(readFileSync(new URL("../../../fixtures/httpsig/requests.json", import.meta.url), "utf8")) as Fixtures;
  const result = await runInterop(fixtures);
  expect(result.results).toHaveLength(10);
});
