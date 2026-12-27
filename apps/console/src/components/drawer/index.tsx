import type { JSX } from "solid-js";
import "./element.js";

declare module "solid-js" {
  namespace JSX {
    interface IntrinsicElements {
      "mitomein-drawer": { heading: string; busy: boolean; "on:dismiss": () => void; children: JSX.Element };
    }
  }
}

export function Drawer(props: {
  title: string;
  onClose: () => void;
  busy?: boolean;
  children: JSX.Element;
}): JSX.Element {
  return <mitomein-drawer heading={props.title} busy={props.busy ?? false} on:dismiss={() => props.onClose()}>
    {props.children}
  </mitomein-drawer>;
}
