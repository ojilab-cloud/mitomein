import { Show, type JSX } from "solid-js";
import type { ApplicationState } from "./model.js";
import { states } from "./messages.js";

const date = new Intl.DateTimeFormat("ja-JP", { dateStyle: "short", timeStyle: "short" });

export function RequestSummary(props: {
  id: string;
  intent: string | null;
  state: ApplicationState;
  createdAt?: number;
}): JSX.Element {
  return <li class="summary-row">
    <a class="summary-title" href={`/#request=${encodeURIComponent(props.id)}`}><bdi>{props.intent || props.id}</bdi></a>
    <Show when={props.createdAt}>{seconds =>
      <time class="summary-meta" dateTime={new Date(seconds() * 1000).toISOString()}>{date.format(seconds() * 1000)}</time>
    }</Show>
    <span class="status-chip" data-status={props.state}>{states[props.state]}</span>
  </li>;
}
