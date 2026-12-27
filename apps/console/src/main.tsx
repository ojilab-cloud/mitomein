import { render } from "solid-js/web";
import { Console } from "./Console.js";
import { createAuthorityApi } from "./authority/api.js";
import { createConsoleApi } from "./requests/api.js";

const root = document.querySelector<HTMLElement>("#console");
if (!root) throw new Error("Console root missing");
render(() => <Console api={createConsoleApi()} authority={createAuthorityApi()} />, root);
