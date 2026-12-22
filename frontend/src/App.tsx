import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { login } from "./api";
import { Shell } from "./components/Shell";
import { allowed } from "./nav";
import { Analytics, Models } from "./pages/Analytics";
import { Account } from "./pages/Account";
import { Audit } from "./pages/Audit";
import { Events } from "./pages/Events";
import { Identity } from "./pages/Identity";
import { Inventory } from "./pages/Inventory";
import { Health, Tenants } from "./pages/Platform";
import { Policies } from "./pages/Policies";
import { Reports, Scanner } from "./pages/Scanner";
import { Settings } from "./pages/Settings";
import { IncidentView, Incidents } from "./pages/Incidents";
import { Overview } from "./pages/Overview";
import { Search } from "./pages/Search";
import { Threats } from "./pages/Threats";
import { Traffic } from "./pages/Traffic";
import { SessionProvider, useMe } from "./session";

const VIEWS: Record<string, () => React.JSX.Element> = {
  "/": Overview,
  "/traffic": Traffic,
  "/threats": Threats,
  "/events": Events,
  "/search": Search,
  "/incidents": Incidents,
  "/reports": Reports,
  "/inventory": Inventory,
  "/policies": Policies,
  "/scanner": Scanner,
  "/ml": Analytics,
  "/identity": Identity,
  "/audit": Audit,
  "/settings": Settings,
  "/tenants": Tenants,
  "/health": Health,
  "/models": Models,
};

function SignIn() {
  return (
    <main className="sign-in panel">
      <h1>Aegis</h1>
      <p className="muted">API protection for your organisation. Sign in with your account and one-time code.</p>
      <button className="primary" onClick={login}>
        Sign in
      </button>
    </main>
  );
}

function Pages() {
  const me = useMe();
  const pages = allowed(me.permissions);
  return (
    <Shell>
      <Routes>
        {pages.map((p) => {
          const View = VIEWS[p.path]!;
          return <Route key={p.path} path={p.path} element={<View />} />;
        })}
        <Route path="/account" element={<Account />} />
        {/* Platform administrators have no overview of tenant traffic: start on their first page. */}
        {!pages.some((p) => p.path === "/") && pages[0] && <Route path="/" element={<Navigate to={pages[0].path} replace />} />}
        {pages.some((p) => p.path === "/incidents") && <Route path="/incidents/:id" element={<IncidentView />} />}
        <Route
          path="*"
          element={
            <>
              <h1>Not available</h1>
              <p className="muted">This page does not exist, or your role may not open it.</p>
            </>
          }
        />
      </Routes>
    </Shell>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <SessionProvider signedOut={<SignIn />}>
        <Pages />
      </SessionProvider>
    </BrowserRouter>
  );
}
