import type { JSX } from "solid-js";
import type { Capability, Effect } from "./model.js";

/** Provider-specific selection and approval classification stay outside the management controller. */
export interface AuthorityProvider {
  title: string;
  load(): Promise<void>;
  resources?(): { resource: string; label: string }[];
  editor(document: Document, add: (capability: Capability, effect?: Effect) => void): JSX.Element;
  allowsPermit(capability: Capability): boolean | undefined;
}
