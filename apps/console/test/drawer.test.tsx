// @vitest-environment jsdom
import { expect, it, vi } from "vitest";
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { Drawer } from "../src/components/drawer/index.js";

it("keeps the dialog label local, projects the form unchanged and dismisses only when not busy", async () => {
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
  const root = document.body.appendChild(document.createElement("div"));
  const close = vi.fn();
  const [busy, setBusy] = createSignal(true);
  const dispose = render(() => <Drawer title="新規作成" busy={busy()} onClose={close}>
    <form><label>名前<input name="name" value="入力値" /></label></form>
  </Drawer>, root);
  try {
    const host = root.querySelector("mitomein-drawer")!;
    await host.updateComplete;
    const shadow = host.shadowRoot!;
    const dialog = shadow.querySelector("dialog")!;
    expect(shadow.getElementById(dialog.getAttribute("aria-labelledby")!)?.textContent).toBe("新規作成");
    expect(shadow.querySelector("slot")!.assignedElements()).toEqual([root.querySelector("form")]);
    expect(new FormData(root.querySelector("form")!).get("name")).toBe("入力値");
    dialog.dispatchEvent(new Event("cancel", { cancelable: true }));
    expect(close).not.toHaveBeenCalled();
    setBusy(false); await host.updateComplete;
    shadow.querySelector("button")!.click();
    expect(close).toHaveBeenCalledOnce();
  } finally { dispose(); root.remove(); }
});
