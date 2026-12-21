import { createConsoleApi } from "./requests/api.js";
import { mountConsole } from "./requests/app.js";
import { mountShell } from "./shell.js";
import { createAuthorityApi } from "./authority/index.js";

const root = document.querySelector<HTMLElement>("#console");
if (!root) throw new Error("Missing Console root");
const shell = mountShell(root);
const app = mountConsole(shell.content, createConsoleApi(), { navigation: shell.navigation, authorityApi: createAuthorityApi() });
void app.start();
