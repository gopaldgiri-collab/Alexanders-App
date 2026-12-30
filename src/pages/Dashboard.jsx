import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Compass, Sparkles, Users } from "lucide-react";
import { api, apiMessage } from "@/lib/api";
import { useAuth } from "@/context/AuthContext";
import { ErrorState, InlineLoader } from "@/components/alexander/States";
import { greeting } from "@/constants/people";

/**
 * Authenticated home. The Node backend returns an empty `data` array for a
 * newly registered user, so this renders a welcoming empty state instead of
 * the (not-yet-built) social feed. Backend/API errors surface visibly with a
 * retry rather than a blank screen.
 */
export default function Dashboard() {
  const { session } = useAuth();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setError("");
    try {
      const { data: payload } = await api.get("/dashboard");
      setData(payload);
    } catch (err) {
      setError(apiMessage(err, "We could not load your dashboard. Please try again."));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const name = session?.identity?.alexander_id || "Alexander";

  return (
    <div data-testid="dashboard-page" className="space-y-8 sm:space-y-12">
      <section className="lux-hero relative overflow-hidden rounded-[2rem] p-5 sm:p-10">
        <p className="eyebrow hidden sm:block">Alexanders.life</p>
        <h1 data-testid="dashboard-greeting" className="display text-2xl text-slate-100 sm:mt-3 sm:text-5xl">
          {greeting()}, <span className="gold-text">{name}</span>.
        </h1>
        <p className="mt-2 max-w-xl text-sm text-slate-400 sm:mt-3 sm:text-lg">
          Welcome to your private world. Your public identity stays anonymous.
        </p>
      </section>

      {error && <ErrorState message={error} onRetry={load} />}
      {!data && !error && <InlineLoader label="Preparing your dashboard…" />}

      {data && (
        <section data-testid="dashboard-empty-state" className="rounded-3xl border border-dashed border-gold/40 bg-[#ffffff] p-8 text-center sm:p-12">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-gold/[0.12]">
            <Sparkles className="h-6 w-6 text-gold-deep" aria-hidden="true" />
          </div>
          <h2 className="display mt-5 text-xl text-slate-100 sm:text-2xl">Your world is ready.</h2>
          <p className="mx-auto mt-2 max-w-md text-sm text-slate-500">
            You’re all set up. As you connect with people, join experiences and build your digital life, your dashboard will fill up here.
          </p>
          <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
            <Link to="/discover" data-testid="dashboard-discover" className="inline-flex items-center gap-2 rounded-full bg-gold px-5 py-2.5 text-sm font-semibold text-obsidian hover:bg-gold-light">
              <Compass className="h-4 w-4" /> Discover people
            </Link>
            <Link to="/connections" data-testid="dashboard-connections" className="inline-flex items-center gap-2 rounded-full border border-white/15 px-5 py-2.5 text-sm font-semibold text-slate-200 hover:border-gold/40 hover:text-gold-light">
              <Users className="h-4 w-4" /> My connections
            </Link>
          </div>
        </section>
      )}
    </div>
  );
}
