import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { ApiError, get, useCsrf, type Me } from "./api";

type State = { me: Me | null; loading: boolean; error: string | null };
export const Session = createContext<Me | null>(null);

export function useMe(): Me {
  const me = useContext(Session);
  if (!me) throw new Error("useMe outside a session");
  return me;
}

export function SessionProvider({ children, signedOut }: { children: ReactNode; signedOut: ReactNode }) {
  const [state, setState] = useState<State>({ me: null, loading: true, error: null });
  useEffect(() => {
    get<Me>("/auth/me")
      .then((me) => {
        useCsrf(me.csrf_token);
        setState({ me, loading: false, error: null });
      })
      .catch((e: unknown) => {
        const status = e instanceof ApiError ? e.status : 0;
        setState({ me: null, loading: false, error: status === 401 ? null : String((e as Error).message) });
      });
  }, []);
  if (state.loading) return <p className="center muted">Loading…</p>;
  if (!state.me) {
    return (
      <>
        {state.error && <p className="center error" role="alert">{state.error}</p>}
        {signedOut}
      </>
    );
  }
  return <Session.Provider value={state.me}>{children}</Session.Provider>;
}
