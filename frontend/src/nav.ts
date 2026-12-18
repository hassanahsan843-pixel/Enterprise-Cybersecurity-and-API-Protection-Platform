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
];

export function allowed(permissions: string[]): Page[] {
  const have = new Set(permissions);
  return PAGES.filter((p) => have.has(p.needs));
}

export function can(permissions: string[], permission: string): boolean {
  return permissions.includes(permission);
}
