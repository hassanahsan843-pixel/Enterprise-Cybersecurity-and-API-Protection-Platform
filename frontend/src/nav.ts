// Pages and the permission each needs. Hiding a link is only for clarity: the
// control plane refuses the data to anyone without the permission.

export type Page = { path: string; title: string; needs: string; group: string };

export const PAGES: Page[] = [
  { path: "/", title: "Overview", needs: "events:read", group: "Monitor" },
  { path: "/traffic", title: "Traffic monitor", needs: "events:read", group: "Monitor" },
  { path: "/threats", title: "Threat detection", needs: "alerts:read", group: "Monitor" },
  { path: "/search", title: "Search", needs: "events:read", group: "Investigate" },
  { path: "/events", title: "Event explorer", needs: "events:read", group: "Investigate" },
  { path: "/incidents", title: "Incidents", needs: "incidents:read", group: "Respond" },
  { path: "/reports", title: "Reports", needs: "scans:read", group: "Respond" },
  { path: "/inventory", title: "API inventory", needs: "apis:read", group: "Protect" },
  { path: "/policies", title: "Security policies", needs: "policies:read", group: "Protect" },
  { path: "/scanner", title: "Vulnerability scanner", needs: "scans:read", group: "Protect" },
  { path: "/ml", title: "ML analytics", needs: "predictions:read", group: "Monitor" },
  { path: "/identity", title: "Identity", needs: "credentials:read", group: "Govern" },
  { path: "/audit", title: "Audit log", needs: "audit:read", group: "Govern" },
  { path: "/settings", title: "Settings", needs: "rules:read", group: "Govern" },
  { path: "/tenants", title: "Tenants", needs: "tenants:read", group: "Platform" },
  { path: "/health", title: "System health", needs: "gateways:read", group: "Platform" },
  { path: "/models", title: "Model registry", needs: "models:read", group: "Platform" },
];

export function allowed(permissions: string[]): Page[] {
  const have = new Set(permissions);
  return PAGES.filter((p) => have.has(p.needs));
}

export function can(permissions: string[], permission: string): boolean {
  return permissions.includes(permission);
}
