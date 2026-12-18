import { BrowserRouter, Route, Routes } from "react-router";
import { login } from "./api";
import { Shell } from "./components/Shell";
import { allowed } from "./nav";
import { Events } from "./pages/Events";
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
