import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { AdminUser } from "@/lib/types";

export type UserAction = "disable" | "enable" | "revoke";

export type UsersRequestKey = "load" | "action";

export type UsersState = {
  /** null until the first load; a reload replaces it whole (no polling, no local patching). */
  users: AdminUser[] | null;
  /** The change the admin is being asked to confirm, by user id. */
  confirm: { action: UserAction; userId: number } | null;
  requests: Requests<UsersRequestKey>;
};

export type UsersReducerAction =
  | RequestAction<UsersRequestKey>
  | { type: "usersLoaded"; users: AdminUser[] }
  | { type: "confirmOpened"; action: UserAction; userId: number }
  | { type: "confirmClosed" };

export function initUsersState(): UsersState {
  return { users: null, confirm: null, requests: createRequests(["load", "action"]) };
}

export function usersReducer(state: UsersState, action: UsersReducerAction): UsersState {
  if (isRequestAction<UsersRequestKey>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "usersLoaded":
      return { ...state, users: action.users };
    case "confirmOpened":
      return { ...state, confirm: { action: action.action, userId: action.userId } };
    case "confirmClosed":
      return setSlice(state, "confirm", null);
  }
}

/** The user being confirmed, if the list still has them (a reload may have removed the row). */
export function confirmTarget(state: UsersState): { action: UserAction; user: AdminUser } | null {
  const { confirm, users } = state;
  const user = confirm && users?.find((u) => u.id === confirm.userId);
  return confirm && user ? { action: confirm.action, user } : null;
}

/** An admin cannot disable their own account (the server refuses it too). Enabling and revoking are always allowed. */
export function isActionBlocked(action: UserAction, user: AdminUser, meId: number | null): boolean {
  return action === "disable" && meId !== null && user.id === meId;
}

/** Revoking the signed-in admin's own sessions signs them out, so the confirm says so. */
export function revokesOwnSession(user: AdminUser, meId: number | null): boolean {
  return meId !== null && user.id === meId;
}
