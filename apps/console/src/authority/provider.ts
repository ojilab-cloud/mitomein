import type { Capability, Effect } from "./model.js";

/** Provider-specific selection and approval classification stay outside the management controller. */
export interface AuthorityProvider {
  title: string;
  load(): Promise<void>;
  editor(document: Document, add: (capability: Capability, effect?: Effect) => void): HTMLElement;
  allowsPermit(capability: Capability): boolean | undefined;
}
