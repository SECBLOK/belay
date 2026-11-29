import { useEffect, useState } from "react";
import { getRouterSetup, setRouterSetup, type RouterSetup } from "../lib/api";

/**
 * "Route Claude Code through Belay" switch for the dashboard (Belay Router).
 *
 * On runs `belay router install --agent claude-code` as the signed-in user: it
 * points Claude Code at the local router in ~/.claude/settings.json, turns on
 * the router's logon entry and starts it. Off undoes that. Renders nothing
 * where the router can't be kept running (belay-router not installed,
 * the web `serve` build, or a platform without router autostart).
 *
 * Unlike the boot-start toggle, the call returns the real new state, so the
 * switch only moves once belay has done the change.
 */
export default function RouterSetupToggle({ className = "" }: { className?: string }) {
  const [state, setState] = useState<RouterSetup | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    // Defer into the promise chain so a synchronous throw (unavailable binding)
    // becomes a caught rejection → hidden, never a crash.
    Promise.resolve()
      .then(() => getRouterSetup())
      .then((s) => { if (live) setState(s); })
      .catch(() => { if (live) setState({ supported: false }); });
    return () => { live = false; };
  }, []);

  if (!state || !state.supported) return null;

  const on = state.routed === true;
  const blockedBy = !on && state.other_base_url ? state.other_base_url : null;

  async function toggle() {
    if (busy || blockedBy) return;
    setBusy(true);
    setError(null);
    try {
      setState(await setRouterSetup(!on));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className={`lg-glass px-4 py-3 ${className}`}>
      <div className="flex items-center justify-between">
        <div className="pr-3">
          <div className="text-sm font-medium text-[#1C1C1E]">Route Claude Code through Belay</div>
          <div className="text-xs text-[var(--text-tertiary)]">
            Checks what Claude Code sends to its model API and swaps secrets for placeholders
            before they leave this computer. Turning it on sets Claude Code's API address in
            ~/.claude/settings.json and starts the Belay router at sign-in. Applies to Claude
            Code started from a terminal.
          </div>
        </div>
        <button
          role="switch"
          aria-checked={on}
          data-testid="router-toggle"
          disabled={busy || blockedBy !== null}
          onClick={toggle}
          title="Toggle routing Claude Code through Belay"
          className="relative h-6 w-11 shrink-0 rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-60"
          style={{ background: on ? "var(--accent, #0A66D6)" : "rgba(0,0,0,0.25)" }}
        >
          <span
            className="absolute top-0.5 h-5 w-5 rounded-full bg-white transition-all"
            style={{ left: on ? "22px" : "2px" }}
          />
        </button>
      </div>
      {busy && (
        <div className="mt-2 text-xs text-[var(--text-tertiary)]">
          {on ? "Turning routing off…" : "Starting the router (loading the model can take a few seconds)…"}
        </div>
      )}
      {blockedBy && (
        <div className="mt-2 text-xs text-[var(--text-tertiary)]">
          Claude Code already sends its requests to {blockedBy}, which Belay didn't set, so Belay
          leaves it alone.
        </div>
      )}
      {on && !busy && state.running === false && (
        <div data-testid="router-not-running" className="mt-2 text-xs" style={{ color: "var(--deny, #C62828)" }}>
          The router isn't running, so Claude Code can't reach its model API. Turn this off and on
          again to restart it.
        </div>
      )}
      {(error ?? state.error) && (
        <div role="alert" className="mt-2 text-xs" style={{ color: "var(--deny, #C62828)" }}>
          {error ?? state.error}
        </div>
      )}
    </div>
  );
}
