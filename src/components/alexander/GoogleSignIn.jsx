import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, apiMessage } from "@/lib/api";
import { FormError } from "@/components/alexander/FormError";
import { useAuth } from "@/context/AuthContext";

const GIS_SCRIPT = "https://accounts.google.com/gsi/client";

function loadScript(src) {
  return new Promise((resolve, reject) => {
    if (document.querySelector(`script[src="${src}"]`)) return resolve();
    const el = document.createElement("script");
    el.src = src;
    el.async = true;
    el.defer = true;
    el.onload = () => resolve();
    el.onerror = () => reject(new Error("Network Error"));
    document.head.appendChild(el);
  });
}

export function GoogleSignIn({ onSuccess, testId = "google-signin" }) {
  const containerRef = useRef(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const { loginWithGoogle } = useAuth();
  const navigate = useNavigate();

  useEffect(() => {
    let cancelled = false;

    async function init() {
      let clientId;
      try {
        const { data } = await api.get("/auth/google/config");
        clientId = data?.client_id;
      } catch (err) {
        if (!cancelled) setError(apiMessage(err, "Google sign-in is unavailable right now."));
        return;
      }

      if (!clientId) {
        if (!cancelled) setError("Google sign-in is not configured yet.");
        return;
      }

      try {
        await loadScript(GIS_SCRIPT);
      } catch {
        if (!cancelled) setError("Cannot reach Alexander. Please try again.");
        return;
      }

      if (cancelled || !window.google?.accounts?.id) return;

      window.google.accounts.id.initialize({
        client_id: clientId,
        callback: async (response) => {
          if (!response?.credential) {
            setError("Google sign-in did not return a token.");
            return;
          }
          setBusy(true);
          setError("");
          try {
            const session = await loginWithGoogle(response.credential);
            if (onSuccess) {
              onSuccess(session);
            } else {
              navigate(session?.account?.onboarding_status === "COMPLETED" ? "/dashboard" : "/onboarding", { replace: true });
            }
          } catch (err) {
            setError(apiMessage(err, "Google sign-in could not be completed."));
          } finally {
            setBusy(false);
          }
        },
      });

      if (cancelled || !containerRef.current) return;
      window.google.accounts.id.renderButton(containerRef.current, {
        theme: "outline",
        size: "large",
        width: 360,
        text: "continue_with",
        shape: "pill",
      });
    }

    init();
    return () => { cancelled = true; };
  }, [loginWithGoogle, navigate, onSuccess]);

  return (
    <>
      <div ref={containerRef} data-testid={testId} className="flex w-full justify-center" />
      {busy && <p className="mt-2 text-center text-xs text-slate-500">Signing you in…</p>}
      <FormError message={error} testId={`${testId}-error`} />
    </>
  );
}
