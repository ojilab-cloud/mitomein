import { createConsoleApi } from "./requests/api.js";
import { mountConsole } from "./requests/app.js";

const root = document.querySelector<HTMLElement>("#console");
if (!root) throw new Error("Missing Console root");
const app = mountConsole(root, createConsoleApi());
void app.start();
