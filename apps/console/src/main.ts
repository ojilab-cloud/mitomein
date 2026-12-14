import { createConsoleApi } from "./requests/api.js";
import { mountConsole } from "./requests/app.js";

const root = document.querySelector<HTMLElement>("#console");
if (!root) throw new Error("Missing Console root");
const app = mountConsole(root, createConsoleApi());
window.addEventListener("offline", () => app.invalidate());
// Discard approval targets before entering the back-forward cache or another tab.
window.addEventListener("pagehide", () => app.invalidate());
window.addEventListener("pageshow", event => { if (event.persisted) void app.start(); });
document.addEventListener("visibilitychange", () => { if (document.hidden) app.invalidate(); });
void app.start();
