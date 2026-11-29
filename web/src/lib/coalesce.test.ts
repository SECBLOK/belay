import { it, expect, vi } from "vitest";
import { coalesce } from "./coalesce";

// A promise the test settles by hand, so "in flight" is under its control.
function deferred() {
  let resolve!: () => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<void>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

const settle = () => new Promise((r) => setTimeout(r, 0));

it("runs a burst of triggers at most twice: the one in flight and one rerun", async () => {
  const pending: ReturnType<typeof deferred>[] = [];
  const run = vi.fn(() => { const d = deferred(); pending.push(d); return d.promise; });
  const trigger = coalesce(run);

  for (let i = 0; i < 500; i++) trigger();
  await settle();
  expect(run).toHaveBeenCalledTimes(1);

  pending[0].resolve();
  await settle();
  expect(run).toHaveBeenCalledTimes(2);

  pending[1].resolve();
  await settle();
  expect(run).toHaveBeenCalledTimes(2);
});

it("runs again for a trigger that comes after the last run settled", async () => {
  const run = vi.fn(() => Promise.resolve());
  const trigger = coalesce(run);
  trigger();
  await settle();
  trigger();
  await settle();
  expect(run).toHaveBeenCalledTimes(2);
});

it("keeps working after a run fails", async () => {
  const run = vi.fn()
    .mockImplementationOnce(() => Promise.reject(new Error("daemon down")))
    .mockImplementation(() => Promise.resolve());
  const trigger = coalesce(run);
  trigger();
  await settle();
  trigger();
  await settle();
  expect(run).toHaveBeenCalledTimes(2);
});

it("keeps working after a run throws synchronously", async () => {
  const run = vi.fn()
    .mockImplementationOnce(() => { throw new Error("binding unavailable"); })
    .mockImplementation(() => Promise.resolve());
  const trigger = coalesce(run);
  trigger();
  await settle();
  trigger();
  await settle();
  expect(run).toHaveBeenCalledTimes(2);
});
