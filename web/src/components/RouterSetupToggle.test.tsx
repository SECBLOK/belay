import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { it, expect, vi, beforeEach } from "vitest";

const { getRouterSetup, setRouterSetup, startRouter } = vi.hoisted(() => ({
  getRouterSetup: vi.fn(),
  setRouterSetup: vi.fn(),
  startRouter: vi.fn(),
}));
vi.mock("../lib/api", () => ({ getRouterSetup, setRouterSetup, startRouter }));

import RouterSetupToggle from "./RouterSetupToggle";

const OFF = { supported: true, routed: false, other_base_url: null, autostart: false, running: false, codex_routed: false };
const ON = { ...OFF, routed: true, autostart: true, running: true };

// Machine-wide (Windows): the administrator's switch, on from install.
const M_ON = { ...ON, on: true, machine: true, switch: "on", state: "armed", routed_by: "machine", problems: [] };
const M_OFF = { ...OFF, on: false, machine: true, switch: "off", state: "absent", routed_by: null, problems: [] };

beforeEach(() => {
  getRouterSetup.mockReset();
  setRouterSetup.mockReset();
  startRouter.mockReset();
});

it("renders nothing where the router is not available", async () => {
  getRouterSetup.mockResolvedValue({ supported: false });
  const { container } = render(<RouterSetupToggle />);
  await waitFor(() => expect(getRouterSetup).toHaveBeenCalled());
  expect(container.firstChild).toBeNull();
});

it("renders nothing when the call itself fails", async () => {
  getRouterSetup.mockRejectedValue(new Error("no bridge"));
  const { container } = render(<RouterSetupToggle />);
  await waitFor(() => expect(getRouterSetup).toHaveBeenCalled());
  expect(container.firstChild).toBeNull();
});

it("turns routing on and shows the new state", async () => {
  getRouterSetup.mockResolvedValue(OFF);
  setRouterSetup.mockResolvedValue(ON);
  render(<RouterSetupToggle />);
  const sw = await screen.findByTestId("router-toggle");
  expect(sw.getAttribute("aria-checked")).toBe("false");
  fireEvent.click(sw);
  expect(setRouterSetup).toHaveBeenCalledWith(true);
  await waitFor(() => expect(sw.getAttribute("aria-checked")).toBe("true"));
});

it("shows belay's error and keeps the switch off when turning on fails", async () => {
  getRouterSetup.mockResolvedValue(OFF);
  setRouterSetup.mockRejectedValue("ANTHROPIC_BASE_URL is already set to https://gw.example (another gateway?).");
  render(<RouterSetupToggle />);
  fireEvent.click(await screen.findByTestId("router-toggle"));
  expect(await screen.findByText(/already set to https:\/\/gw\.example/)).toBeTruthy();
  expect(screen.getByTestId("router-toggle").getAttribute("aria-checked")).toBe("false");
});

it("does not offer to replace another gateway's address", async () => {
  getRouterSetup.mockResolvedValue({ ...OFF, other_base_url: "https://gw.example" });
  render(<RouterSetupToggle />);
  const sw = await screen.findByTestId("router-toggle");
  expect(sw.hasAttribute("disabled")).toBe(true);
  expect(screen.getByText(/https:\/\/gw\.example/)).toBeTruthy();
});

it("warns when routing is on but the router is not running", async () => {
  getRouterSetup.mockResolvedValue({ ...ON, running: false });
  render(<RouterSetupToggle />);
  expect(await screen.findByTestId("router-not-running")).toBeTruthy();
});

it("machine-wide: is on from install and says changing it needs an administrator", async () => {
  getRouterSetup.mockResolvedValue(M_ON);
  render(<RouterSetupToggle />);
  const sw = await screen.findByTestId("router-toggle");
  expect(sw.getAttribute("aria-checked")).toBe("true");
  expect(screen.getByText(/asks for administrator\s+rights/)).toBeTruthy();
  expect(screen.queryByTestId("router-pending")).toBeNull();
});

it("machine-wide: a declined administrator prompt leaves the switch on and says nothing changed", async () => {
  getRouterSetup.mockResolvedValue(M_ON);
  setRouterSetup.mockRejectedValue("Administrator rights were not given, so nothing was changed.");
  render(<RouterSetupToggle />);
  fireEvent.click(await screen.findByTestId("router-toggle"));
  expect(setRouterSetup).toHaveBeenCalledWith(false);
  expect(await screen.findByText(/nothing was changed/)).toBeTruthy();
  expect(screen.getByTestId("router-toggle").getAttribute("aria-checked")).toBe("true");
  // The state shown is read again, not assumed.
  await waitFor(() => expect(getRouterSetup).toHaveBeenCalledTimes(2));
});

it("machine-wide: turning it off with administrator rights shows it off", async () => {
  getRouterSetup.mockResolvedValue(M_ON);
  setRouterSetup.mockResolvedValue(M_OFF);
  render(<RouterSetupToggle />);
  const sw = await screen.findByTestId("router-toggle");
  fireEvent.click(sw);
  await waitFor(() => expect(sw.getAttribute("aria-checked")).toBe("false"));
});

it("machine-wide: on but not armed yet says nothing is routed until the router answers", async () => {
  getRouterSetup.mockResolvedValue({ ...M_ON, routed: false, routed_by: null, state: "pending", running: true });
  render(<RouterSetupToggle />);
  expect(await screen.findByTestId("router-pending")).toBeTruthy();
  expect(screen.getByTestId("router-toggle").getAttribute("aria-checked")).toBe("true");
});

it("machine-wide: a stopped router can be started without administrator rights", async () => {
  getRouterSetup.mockResolvedValue({ ...M_ON, running: false });
  startRouter.mockResolvedValue(M_ON);
  render(<RouterSetupToggle />);
  expect(await screen.findByTestId("router-not-running")).toBeTruthy();
  expect(screen.getByText(/belay router recover/)).toBeTruthy();
  fireEvent.click(screen.getByTestId("router-start"));
  expect(startRouter).toHaveBeenCalled();
  expect(setRouterSetup).not.toHaveBeenCalled();
  await waitFor(() => expect(screen.queryByTestId("router-not-running")).toBeNull());
});

it("machine-wide: a stopped router locks Claude Code out only once routing is armed", async () => {
  getRouterSetup.mockResolvedValue({ ...M_ON, state: "armed", running: false });
  const armed = render(<RouterSetupToggle />);
  expect((await screen.findByTestId("router-not-running")).textContent).toMatch(/can't reach its model/);
  armed.unmount();
  getRouterSetup.mockResolvedValue({ ...M_ON, routed: false, routed_by: null, state: "pending", running: false });
  render(<RouterSetupToggle />);
  const note = await screen.findByTestId("router-not-running");
  expect(note.textContent).toMatch(/not routed and nothing is inspected/);
  expect(note.textContent).not.toMatch(/can't reach/);
});

it("machine-wide: paused by an administrator is shown as off with the reason", async () => {
  getRouterSetup.mockResolvedValue({ ...M_OFF, switch: "paused", state: "pending" });
  render(<RouterSetupToggle />);
  expect(await screen.findByTestId("router-paused")).toBeTruthy();
  expect(screen.getByTestId("router-toggle").getAttribute("aria-checked")).toBe("false");
});
