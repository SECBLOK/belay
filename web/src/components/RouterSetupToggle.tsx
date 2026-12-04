import { useEffect, useState } from "react";
import { getRouterSetup, setRouterSetup, startRouter, type RouterSetup } from "../lib/api";

/**
 * "Route Claude Code through Belay" switch for the dashboard (Belay Router).
 *
 * On Windows the switch is machine-wide: it is on from install, for every account,
 * and both directions go through `belay router protect enable | disable` behind the
 * elevation prompt, so turning it off needs an administrator. It covers Claude Code
 * in a terminal (its API address) and the Claude desktop app's Code tab (Belay's
 * hooks). The router is started as the signed-in user, never elevated.
 *
 * Elsewhere the switch is the account's own (`belay router install | uninstall
 * --agent claude-code`, no rights needed). Renders nothing where the router can't be
 * kept running (belay-router not installed, the web `serve` build, or a platform
 * without router autostart).
 *
 * The call returns the real new state, so the switch only moves once belay has done
 * the change. A declined elevation prompt changes nothing and says so.
 */
export default function RouterSetupToggle({ className = "" }: { className?: string }) {
  const [state, setState] = useState<RouterSetup | null>(null);
  const [busy, setBusy] = useState<"switch" | "start" | null>(null);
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

  const machine = state.machine === true;
  const on = state.on ?? state.routed === true;
  // Another gateway's address is never replaced from here. Machine-wide routing that is
  // already on can still be turned off.
  const blockedBy = !on && state.other_base_url ? state.other_base_url : null;

  async function run(what: "switch" | "start", action: () => Promise<RouterSetup>) {
    if (busy) return;
    setBusy(what);
    setError(null);
    try {
      setState(await action());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      // A declined prompt changes nothing, a failed step may have changed something: show what is true.
      try {
        setState(await getRouterSetup());
      } catch {
        // keep the last known state
      }
    } finally {
      setBusy(null);
    }
  }

  const toggle = () => { if (!blockedBy) void run("switch", () => setRouterSetup(!on)); };
  const notRunning = on && state.running === false;
  const pending = machine && on && state.state !== "armed" && !notRunning;

  return (
    <div className={`lg-glass px-4 py-3 ${className}`}>
      <div className="flex items-center justify-between">
        <div className="pr-3">
          <div className="text-sm font-medium text-[#1C1C1E]">Route Claude Code through Belay</div>
          {machine ? (
            <div className="text-xs text-[var(--text-tertiary)]">
              Checks what Claude Code sends to its model and swaps secrets for placeholders before
              they leave this computer: Claude Code in a terminal through its API address, the
              Claude desktop app's Code tab through Belay's hooks. On for every account on this
              computer, and the Belay router starts at sign-in. Changing it asks for administrator
              rights.
            </div>
          ) : (
            <div className="text-xs text-[var(--text-tertiary)]">
              Checks what Claude Code sends to its model API and swaps secrets for placeholders
              before they leave this computer. Turning it on sets Claude Code's API address in
              ~/.claude/settings.json and starts the Belay router at sign-in. Applies to Claude
              Code started from a terminal.
            </div>
          )}
        </div>
        <button
          role="switch"
          aria-checked={on}
          data-testid="router-toggle"
          disabled={busy !== null || blockedBy !== null}
          onClick={toggle}
          title={machine ? "Toggle routing Claude Code through Belay (asks for administrator rights)" : "Toggle routing Claude Code through Belay"}
          className="relative h-6 w-11 shrink-0 rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-60"
          style={{ background: on ? "var(--accent, #0A66D6)" : "rgba(0,0,0,0.25)" }}
        >
          <span
            className="absolute top-0.5 h-5 w-5 rounded-full bg-white transition-all"
            style={{ left: on ? "22px" : "2px" }}
          />
        </button>
      </div>
      {busy === "switch" && (
        <div data-testid="router-busy" className="mt-2 text-xs text-[var(--text-tertiary)]">
          {machine
            ? "Waiting for the administrator prompt. Nothing changes if you decline it."
            : on
              ? "Turning routing off…"
              : "Starting the router (loading the model can take a few seconds)…"}
        </div>
      )}
      {busy === "start" && (
        <div className="mt-2 text-xs text-[var(--text-tertiary)]">
          Starting the router (loading the model can take a few seconds)…
        </div>
      )}
      {blockedBy && (
        <div className="mt-2 text-xs text-[var(--text-tertiary)]">
          Claude Code already sends its requests to {blockedBy}, which Belay didn't set, so Belay
          leaves it alone.
        </div>
      )}
      {machine && !busy && state.switch === "paused" && (
        <div data-testid="router-paused" className="mt-2 text-xs text-[var(--text-tertiary)]">
          Paused by an administrator (<code>belay router recover</code>): Claude Code connects
          directly and nothing is inspected. Turn this on to route it again.
        </div>
      )}
      {pending && !busy && (
        <div data-testid="router-pending" className="mt-2 text-xs text-[var(--text-tertiary)]">
          On, and not in effect yet: Claude Code is not routed until the router answers. That
          takes up to a minute after the router starts.
        </div>
      )}
      {notRunning && !busy && (
        <div data-testid="router-not-running" className="mt-2 text-xs" style={{ color: "var(--deny, #C62828)" }}>
          {machine ? (
            <>
              {state.state === "armed"
                ? "The router isn't running, so Claude Code can't reach its model."
                : "The router isn't running, so Claude Code is not routed and nothing is inspected."}{" "}
              It is started again by itself within a minute.{" "}
              <button
                data-testid="router-start"
                onClick={() => void run("start", startRouter)}
                className="underline"
              >
                Start it now
              </button>
              . If it does not start, <code>belay router recover</code> in an administrator
              terminal lets Claude Code through.
            </>
          ) : (
            <>
              The router isn't running, so Claude Code can't reach its model API. Turn this off and on
              again to restart it.
            </>
          )}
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
