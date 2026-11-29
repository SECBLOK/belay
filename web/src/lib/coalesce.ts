/**
 * Wrap a reload so a burst of triggers runs it at most twice: the run already
 * in flight, then one rerun that picks up everything that arrived meanwhile.
 *
 * The views reload on every audit event, and each reload re-reads the whole
 * audit log. On launch the app replays up to 500 past rows as events, so one
 * reload per event queued hundreds of full reads and left the dashboard empty
 * for many seconds.
 *
 * `run` handles its own errors; a failed run never stops later triggers.
 */
export function coalesce(run: () => Promise<unknown>): () => void {
  let running = false;
  let again = false;
  const trigger = (): void => {
    if (running) {
      again = true;
      return;
    }
    running = true;
    Promise.resolve()
      .then(run)
      .catch(() => {})
      .finally(() => {
        running = false;
        if (again) {
          again = false;
          trigger();
        }
      });
  };
  return trigger;
}
