const TOKEN_KEY = "cti_token";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export const tokenStore = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (t: string) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

let onUnauthorized: () => void = () => {};
export const setUnauthorizedHandler = (fn: () => void) => (onUnauthorized = fn);

type Params = Record<string, string | number | boolean | string[] | undefined | null>;

export function qs(params?: Params): string {
  if (!params) return "";
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => sp.append(k, x));
    else sp.append(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

async function request<T>(method: string, path: string, body?: unknown, params?: Params, raw = false): Promise<T> {
  const headers: Record<string, string> = {};
  const token = tokenStore.get();
  if (token) headers.Authorization = `Bearer ${token}`;
  let payload: BodyInit | undefined;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const res = await fetch(`/api${path}${qs(params)}`, { method, headers, body: payload });
  if (res.status === 401 && path !== "/auth/login") {
    tokenStore.clear();
    onUnauthorized();
  }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const j = await res.json();
      msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, msg);
  }
  if (raw) return res as unknown as T;
  return res.status === 204 ? (undefined as T) : res.json();
}

export const api = {
  get: <T = any>(p: string, params?: Params) => request<T>("GET", p, undefined, params),
  post: <T = any>(p: string, body?: unknown) => request<T>("POST", p, body === undefined ? {} : body),
  put: <T = any>(p: string, body?: unknown) => request<T>("PUT", p, body),
  patch: <T = any>(p: string, body?: unknown) => request<T>("PATCH", p, body),
  del: <T = any>(p: string) => request<T>("DELETE", p),
  async download(p: string, params?: Params) {
    const res = await request<Response>("GET", p, undefined, params, true);
    const blob = await res.blob();
    const name = /filename=([^;]+)/.exec(res.headers.get("content-disposition") ?? "")?.[1] ?? "export.xlsx";
    const url = URL.createObjectURL(blob);
    const a = Object.assign(document.createElement("a"), { href: url, download: name });
    a.click();
    URL.revokeObjectURL(url);
  },
};

export const fmtDate = (s?: string | null) => (s ? new Date(s).toLocaleString("vi-VN", { hour12: false }) : "—");
export const fmtDay = (s?: string | null) => (s ? new Date(s).toLocaleDateString("vi-VN") : "—");
export const pct = (v?: number | null) => (v === undefined || v === null ? "—" : `${(v * 100).toFixed(v < 0.01 ? 2 : 1)}%`);
