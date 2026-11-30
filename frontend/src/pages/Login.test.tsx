import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { AuthProvider } from "../lib/auth";
import Login from "./Login";

const getMock = vi.fn();
vi.mock("../lib/api", async (orig) => ({ ...(await orig<typeof import("../lib/api")>()), get: (...a: unknown[]) => getMock(...a) }));

function renderLogin() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}><MemoryRouter><AuthProvider><Login /></AuthProvider></MemoryRouter></QueryClientProvider>);
}

describe("Login page", () => {
  afterEach(() => getMock.mockReset());
  it("shows bootstrap form when no users exist", async () => {
    getMock.mockResolvedValue({ needs_bootstrap: true });
    renderLogin();
    expect(await screen.findByText("Create the first local administrator")).toBeInTheDocument();
    expect(screen.getByLabelText("Workspace name")).toBeInTheDocument();
  });
  it("shows sign in when users exist", async () => {
    getMock.mockResolvedValue({ needs_bootstrap: false });
    renderLogin();
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
  });
});
