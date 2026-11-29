import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { it, expect, vi, beforeEach } from "vitest";

const { getRouterSetup, setRouterSetup } = vi.hoisted(() => ({
  getRouterSetup: vi.fn(),
  setRouterSetup: vi.fn(),
}));
vi.mock("../lib/api", () => ({ getRouterSetup, setRouterSetup }));

import RouterSetupToggle from "./RouterSetupToggle";

const OFF = { supported: true, routed: false, other_base_url: null, autostart: false, running: false, codex_routed: false };
const ON = { ...OFF, routed: true, autostart: true, running: true };

beforeEach(() => {
  getRouterSetup.mockReset();
  setRouterSetup.mockReset();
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
