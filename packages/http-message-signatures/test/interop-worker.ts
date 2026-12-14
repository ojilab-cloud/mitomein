import { runInterop, type Fixtures } from "./interop.js";

// Standalone local probe. This entrypoint is never part of the Broker build.
export default {
  async fetch(request: Request): Promise<Response> {
    try {
      const fixtures = await request.json() as Fixtures;
      const result = await runInterop(fixtures);
      return Response.json({ runtime: "workerd", ...result });
    } catch (error) {
      return Response.json({ runtime: "workerd", error: String(error) }, { status: 500 });
    }
  },
};
