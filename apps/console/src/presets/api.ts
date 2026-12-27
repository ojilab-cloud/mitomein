import { ApiError } from "../requests/api.js";
import { parseCatalog, type Catalog, type Change } from "./model.js";

export interface PresetApi { read(): Promise<Catalog>; save(change: Change): Promise<void> }
export function createPresetApi(transport: typeof fetch = fetch): PresetApi {
  async function request(change?: Change): Promise<Response> {
    const response = await transport("/v1/console/presets", { method: change === undefined ? "GET" : "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: change === undefined ? { Accept: "application/json" } : { Accept: "application/json", "Content-Type": "application/json" },
      ...(change === undefined ? {} : { body: JSON.stringify(change) }) });
    if (!response.ok) throw new ApiError(response.status);
    return response;
  }
  return {
    async read() {
      const response = await request();
      if (response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw new Error("Invalid response type");
      return parseCatalog(await response.json());
    },
    async save(change) { const response = await request(change); if (response.status !== 201) throw new ApiError(response.status); },
  };
}
