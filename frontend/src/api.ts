// The control plane, on this origin. The session is an HttpOnly cookie that
// scripts cannot read; changes also carry the CSRF token from /auth/me.

export const API = "/api/v1";

export type Me = {
  subject: string;
  email: string;
  role: string;
  permissions: string[];
  tenant_id: string | null;
  auth_time: string;
  csrf_token: string;
};

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

let csrf = "";
export function useCsrf(token: string) {
  csrf = token;
}

async function detail(reply: Response): Promise<string> {
  try {
    const body = await reply.json();
    return typeof body.detail === "string" ? body.detail : `Request failed (${reply.status})`;
  } catch {
    return `Request failed (${reply.status})`;
  }
}

export async function get<T>(path: string, params: Record<string, string | number | undefined> = {}): Promise<T> {
  const query = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") query.set(k, String(v));
  const reply = await fetch(`${API}${path}${query.size ? `?${query}` : ""}`, {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  if (!reply.ok) throw new ApiError(reply.status, await detail(reply));
  return reply.json() as Promise<T>;
}

export async function send<T>(method: "POST" | "PUT" | "DELETE", path: string, body?: unknown): Promise<T | null> {
  const reply = await fetch(`${API}${path}`, {
    method,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!reply.ok) throw new ApiError(reply.status, await detail(reply));
  return reply.status === 204 ? null : (reply.json() as Promise<T>);
}

export function login() {
  window.location.assign(`${API}/auth/login`);
}
