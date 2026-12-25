// Same-origin API via Next rewrite proxy (/api/* -> API origin).
// Sessions are HttpOnly cookies set by the API; no token is stored in JS.
// credentials:"include" sends cookies; X-Requested-With on every mutation
// satisfies the API CSRF custom-header check.
export class ApiError extends Error {
  status: number; code?: string;
  constructor(status: number, detail: string, code?: string) { super(detail); this.status = status; this.code = code; }
}
const MUTATING = new Set(["POST", "PUT", "PATCH", "DELETE"]);
function headersFor(init: RequestInit): Headers {
  const h = new Headers(init.headers);
  const method = (init.method || "GET").toUpperCase();
  if (MUTATING.has(method)) h.set("X-Requested-With", "XMLHttpRequest");
  if (init.body && typeof init.body === "string" && !h.has("Content-Type")) h.set("Content-Type", "application/json");
  return h;
}
async function raw(path: string, init: RequestInit): Promise<Response> {
  return fetch(`/api/v1${path}`, { ...init, headers: headersFor(init), credentials: "include" });
}
let refreshing: Promise<boolean> | null = null;
function refreshOnce(): Promise<boolean> {
  refreshing ??= raw("/auth/refresh", { method: "POST" }).then((r) => r.ok).catch(() => false)
    .finally(() => { refreshing = null; });
  return refreshing;
}
async function parseError(res: Response): Promise<ApiError> {
  let detail = `Request failed (${res.status})`, code: string | undefined;
  try {
    const d = await res.json();
    if (typeof d?.detail === "string") detail = d.detail;
    else if (Array.isArray(d?.detail) && d.detail[0]?.msg) detail = String(d.detail[0].msg);
    else if (typeof d?.message === "string") detail = d.message;
    code = d?.code ?? (d?.mfa_required ? "mfa_required" : undefined);
    if (d?.mfa_required) detail = "MFA code required";
  } catch { /* non-JSON error body */ }
  return new ApiError(res.status, detail, code);
}
export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const attempt = async (): Promise<Response> => {
    try { return await raw(path, init); }
    catch { throw new ApiError(0, "Cannot reach the AegisTrace API. Check that the API service is running, then retry."); }
  };
  let res = await attempt();
  const noRefresh = ["/auth/login", "/auth/register", "/auth/refresh", "/auth/mfa"].some((p) => path.startsWith(p));
  if (res.status === 401 && !noRefresh && (await refreshOnce())) res = await attempt();
  if (!res.ok) throw await parseError(res);
  if (res.status === 204) return undefined as T;
  try { return (await res.json()) as T; }
  catch { throw new ApiError(res.status, "The API returned an unreadable response. Try again."); }
}
export const post = <T,>(path: string, body?: unknown) =>
  api<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });
export const put = <T,>(path: string, body: unknown) => api<T>(path, { method: "PUT", body: JSON.stringify(body) });
export const patch = <T,>(path: string, body: unknown) => api<T>(path, { method: "PATCH", body: JSON.stringify(body) });
export const del = <T,>(path: string) => api<T>(path, { method: "DELETE" });
export async function logout(): Promise<boolean> {
  try { return (await raw("/auth/logout", { method: "POST" })).ok; } catch { return false; }
}
export const errMsg = (e: unknown) => (e instanceof Error ? e.message : "Something went wrong. Try again.");
export const isAuthError = (e: unknown) => e instanceof ApiError && e.status === 401;
