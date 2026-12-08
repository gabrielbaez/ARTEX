import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { IdentityAuditEvent, IdentityAuditPage } from "@/lib/types";

/** Events per page. The server's own default is the same; its cap is 200. */
export const AUDIT_PAGE_SIZE = 50;

/** The filter value that means every event. An event name is never empty, so "" cannot clash with one. */
export const ALL_EVENTS = "";

export type AuditRequestKey = "load" | "more";

export type AuditState = {
  /** null until the first page of the current filter has arrived. */
  events: IdentityAuditEvent[] | null;
  /** The cursor of the next page; null when the loaded events reach the end. */
  nextBefore: number | null;
  /** An exact event name, or ALL_EVENTS. */
  filter: string;
  requests: Requests<AuditRequestKey>;
};

export type AuditAction =
  | RequestAction<AuditRequestKey>
  // A page carries the filter it was asked for, so one that arrives after the filter changed is dropped.
  | { type: "firstPageLoaded"; filter: string; page: IdentityAuditPage }
  | { type: "pageAppended"; after: number; filter: string; page: IdentityAuditPage }
  | { type: "filterChanged"; filter: string };

export function initAuditState(): AuditState {
  return { events: null, nextBefore: null, filter: ALL_EVENTS, requests: createRequests(["load", "more"]) };
}

export function auditReducer(state: AuditState, action: AuditAction): AuditState {
  if (isRequestAction<AuditRequestKey>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "firstPageLoaded":
      if (action.filter !== state.filter) return state;
      return { ...state, events: action.page.events, nextBefore: action.page.next_before };
    case "pageAppended": {
      // A page is appended only to the list it continues: one requested with an older cursor (the filter
      // changed and changed back, or a refresh loaded a new first page meanwhile) would skip events.
      if (action.filter !== state.filter || state.events === null || action.after !== state.nextBefore) return state;
      // An event that is already listed is not listed twice (a reload and a "Load more" can overlap).
      const seen = new Set(state.events.map((e) => e.id));
      const events = [...state.events, ...action.page.events.filter((e) => !seen.has(e.id))];
      return { ...state, events, nextBefore: action.page.next_before };
    }
    case "filterChanged":
      // A new filter starts over: the old list and cursor belong to the old filter.
      if (action.filter === state.filter) return state;
      return { ...state, filter: action.filter, events: null, nextBefore: null };
  }
}
