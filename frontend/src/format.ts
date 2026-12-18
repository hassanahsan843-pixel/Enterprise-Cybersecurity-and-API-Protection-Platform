// Display helpers. Everything here returns plain strings: React renders them as
// text, so event content can never become markup.

const timeFormat = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});
const dateFormat = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

export function time(value: string | null | undefined): string {
  return value ? timeFormat.format(new Date(value)) : "–";
}

export function when(value: string | null | undefined): string {
  return value ? dateFormat.format(new Date(value)) : "–";
}

export function count(n: number | null | undefined): string {
  if (n === null || n === undefined) return "–";
  return new Intl.NumberFormat(undefined, { maximumFractionDigits: n < 10 ? 1 : 0 }).format(n);
}

export function short(value: string | null | undefined, length = 40): string {
  if (!value) return "–";
  return value.length > length ? `${value.slice(0, length - 1)}…` : value;
}

// The decision a gateway made, in words a person scans quickly.
export const ACTIONS: Record<string, string> = {
  ALLOWED: "Allowed",
  BLOCKED: "Blocked",
  MONITORED: "Would block",
  CHALLENGED: "Challenged",
};

export function action(value: string): string {
  return ACTIONS[value] ?? value;
}
