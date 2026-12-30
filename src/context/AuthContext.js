import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";

const AuthContext = createContext(null);

/**
 * Map the Node backend's auth responses into the session shape the app expects:
 *   { account: { onboarding_status }, identity: { alexander_id }, user, authenticated }
 * The backend user carries `alexander_id` (the public handle). A newly
 * registered user is treated as onboarded so they land on the dashboard.
 */
function normalizeSession(data) {
  if (!data) return false;
  const user = data.user || data;
  const alexanderId = user.alexander_id || user.name || user.handle || "Alexander";
  return {
    authenticated: data.authenticated !== false,
    account: { onboarding_status: user.onboarding_status || "COMPLETED" },
    identity: { alexander_id: alexanderId },
    user
  };
}

export function AuthProvider({ children }) {
  const [session, setSession] = useState(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const { data } = await api.get("/auth/me");
      const next = normalizeSession(data);
      setSession(next);
      return next;
    } catch (error) {
      // No refresh endpoint on the Node backend; any failure means signed out.
      setSession(false);
      return false;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const login = useCallback(async (email, password) => {
    const { data } = await api.post("/auth/login", { email, password });
    const next = normalizeSession(data);
    setSession(next);
    setLoading(false);
    return next;
  }, []);

  const register = useCallback(async (email, password) => {
    const { data } = await api.post("/auth/register", { email, password });
    const next = normalizeSession(data);
    setSession(next);
    setLoading(false);
    return next;
  }, []);

  const loginWithGoogle = useCallback(async (credential) => {
    const { data } = await api.post("/auth/google", { credential });
    const next = normalizeSession(data);
    setSession(next);
    setLoading(false);
    return next;
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.post("/auth/logout");
    } finally {
      setSession(false);
    }
  }, []);

  const value = useMemo(
    () => ({ session, loading, refresh, login, register, loginWithGoogle, logout, setSession }),
    [session, loading, refresh, login, register, loginWithGoogle, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
