import { css, html, LitElement } from "lit";

/** Mounting opens a modal. A dismiss event asks the owner to discard the form and unmount. */
export class MitomeinDrawer extends LitElement {
  static override properties = { heading: { type: String }, busy: { type: Boolean } };
  declare heading: string;
  declare busy: boolean;

  static override styles = css`
    dialog {
      box-sizing: border-box;
      margin: 0;
      margin-inline-start: auto;
      inline-size: min(100%, 36rem);
      max-inline-size: none;
      block-size: 100dvh;
      max-block-size: none;
      border: none;
      padding: 0;
      color: inherit;
      box-shadow: 0 0 2rem #19171530;
      overscroll-behavior: contain;
    }
    dialog[open] { display: grid; grid-template-rows: auto minmax(0, 1fr); }
    dialog::backdrop { background: #211e1966; }
    @media (prefers-reduced-motion: no-preference) {
      dialog[open] { transition: transform 200ms ease-out; }
      dialog[open]::backdrop { transition: opacity 200ms ease-out; }
      @starting-style {
        dialog[open] { transform: translateX(100%); }
        dialog[open]:dir(rtl) { transform: translateX(-100%); }
        dialog[open]::backdrop { opacity: 0; }
      }
    }
    .heading { display: flex; align-items: center; justify-content: space-between; gap: 1rem;
      padding: .8rem clamp(1rem, 4vw, 1.5rem); border-block-end: 1px solid #dedad2; }
    h2 { margin: 0; font-size: 1.2rem; overflow-wrap: anywhere; }
    button { font: inherit; color: #822719; background: transparent; border: 0; border-radius: .4rem;
      padding: .5rem; min-block-size: 44px; flex-shrink: 0; cursor: pointer; }
    button:hover { background: #f5ede8; }
    button:disabled { color: #665e58; cursor: wait; }
    button:focus-visible { outline: 3px solid currentColor; }
    .body { overflow: auto; padding: clamp(1rem, 4vw, 1.5rem); overscroll-behavior: contain; }
  `;

  override connectedCallback(): void {
    super.connectedCallback();
    void this.updateComplete.then(() => {
      const dialog = this.renderRoot.querySelector("dialog");
      if (this.isConnected && dialog && !dialog.open) dialog.showModal();
    });
  }
  override disconnectedCallback(): void {
    this.renderRoot.querySelector("dialog")?.close();
    super.disconnectedCallback();
  }
  private dismiss(event: Event): void {
    event.preventDefault();
    if (this.busy) return;
    this.renderRoot.querySelector("dialog")?.close();
    this.dispatchEvent(new Event("dismiss"));
  }
  protected override render() {
    return html`<dialog aria-labelledby="heading" @cancel=${this.dismiss}
      @keydown=${(event: KeyboardEvent) => { if (event.key === "Escape") event.stopPropagation(); }}>
      <div class="heading"><h2 id="heading">${this.heading}</h2>
        <button type="button" ?disabled=${this.busy} @click=${this.dismiss}>閉じる</button>
      </div>
      <div class="body"><slot></slot></div>
    </dialog>`;
  }
}

customElements.define("mitomein-drawer", MitomeinDrawer);
declare global {
  interface HTMLElementTagNameMap { "mitomein-drawer": MitomeinDrawer }
}
