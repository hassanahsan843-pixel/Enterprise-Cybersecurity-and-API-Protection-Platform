import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink } from "react-router";
import { send } from "../api";
import { allowed } from "../nav";
import { useMe } from "../session";

type Theme = "dark" | "light";

function initialTheme(): Theme {
  const saved = localStorage.getItem("aegis-theme");
  if (saved === "dark" || saved === "light") return saved;
  return window.matchMedia?.("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

export function Shell({ children }: { children: ReactNode }) {
  const me = useMe();
  const [theme, setTheme] = useState<Theme>(initialTheme);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("aegis-theme", theme);
  }, [theme]);

  const pages = allowed(me.permissions);
  const groups = [...new Set(pages.map((p) => p.group))];

  async function logout() {
    try {
      await send("POST", "/auth/logout");
    } finally {
      window.location.assign("/");
    }
  }

  return (
    <div className="shell">
      <a className="skip" href="#content">
        Skip to content
      </a>
      <nav className="sidebar" aria-label="Pages">
        <div className="brand">Aegis</div>
        {groups.map((g) => (
          <div className="nav-group nav" key={g}>
            <h2>{g}</h2>
            {pages
              .filter((p) => p.group === g)
              .map((p) => (
                <NavLink key={p.path} to={p.path} end={p.path === "/"}>
                  {p.title}
                </NavLink>
              ))}
          </div>
        ))}
        {pages.length === 0 && <p className="muted">Your role has no pages here yet.</p>}
      </nav>
      <div className="main">
        <header className="topbar">
          <span className="muted">
            <Link to="/account">{me.email}</Link> · {me.role.replace("_", " ")}
          </span>
          <button onClick={() => setTheme(theme === "dark" ? "light" : "dark")} aria-label={`Use the ${theme === "dark" ? "light" : "dark"} theme`}>
            {theme === "dark" ? "Light" : "Dark"} theme
          </button>
          <button onClick={logout}>Log out</button>
        </header>
        <main id="content" className="content" tabIndex={-1}>
          {children}
        </main>
      </div>
    </div>
  );
}
