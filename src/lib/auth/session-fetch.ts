import { isConsoleApi } from "./paths";

/** 只将当前会话发给同源管理 API，忽略更换会话前发出的请求返回的 401。 */
export function installSessionFetch(getSession: () => string | null, onUnauthorized: () => void) {
  const original = window.fetch;
  const wrapped: typeof fetch = async (input, init) => {
    const session = getSession();
    if (!session || !isConsoleApi(input, window.location.origin, document.baseURI)) {
      return original(input, init);
    }

    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    if (!headers.has("x-session")) headers.set("x-session", session);
    const response = await original(input, { ...init, mode: "same-origin", headers });
    if (response.status === 401 && headers.get("x-session") === session && session === getSession()) {
      onUnauthorized();
    }
    return response;
  };
  window.fetch = wrapped;
  return () => {
    if (window.fetch === wrapped) window.fetch = original;
  };
}
