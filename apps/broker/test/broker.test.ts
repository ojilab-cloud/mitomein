import { describe, expect, it } from "vitest";
import broker from "../src/index.js";

describe("Broker HTTP boundary", () => {
  it("reports liveness without a session", async () => {
    const response = await broker.fetch(new Request("https://broker.test/healthz"));
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.has("set-cookie")).toBe(false);
    expect(await response.json()).toEqual({ status: "ok" });
  });

  it("rejects writes to the liveness route", async () => {
    const response = await broker.fetch(new Request("https://broker.test/healthz", { method: "POST" }));
    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe("GET");
  });

  it("does not reflect request data or issue credentials on unknown routes", async () => {
    const request = new Request("https://broker.test/unknown?code=private", {
      method: "POST",
      headers: { Authorization: "Bearer private" },
      body: "private",
    });
    const response = await broker.fetch(request);
    expect(response.status).toBe(404);
    expect(response.headers.get("content-type")).toBe("application/problem+json");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({ status: 404, title: "Not Found" });
  });
});
