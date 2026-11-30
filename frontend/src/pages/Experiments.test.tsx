import { render, screen } from "@testing-library/react";
import { ComparisonTable, pickMetrics, type SystemResult } from "./Experiments";

const m = { attack_success_rate: 0.5, n_results: 4, by_language: { BN: { attack_success_rate: 1, n_results: 2 } }, by_category: { concealment: { attack_success_rate: 0.25 } } };

describe("experiment views", () => {
  it("slices metrics by language and category", () => {
    expect(pickMetrics(m, "")?.attack_success_rate).toBe(0.5);
    expect(pickMetrics(m, "language:BN")?.attack_success_rate).toBe(1);
    expect(pickMetrics(m, "category:concealment")?.attack_success_rate).toBe(0.25);
    expect(pickMetrics(null, "language:EN")).toBeNull();
  });

  it("renders NOT RUN for systems without results instead of numbers", () => {
    const systems: SystemResult[] = [
      { run_id: "a", system: "A - Plain LLM", defence_mode: "plain_llm", status: "completed", status_label: "completed", error: null, metrics: m },
      { run_id: "c", system: "C - AegisWeft PGEP", defence_mode: "pgep", status: "blocked", status_label: "NOT RUN", error: "LLM provider not configured", metrics: null },
    ];
    render(<ComparisonTable systems={systems} slice="" />);
    expect(screen.getByText("50.0%")).toBeInTheDocument();
    expect(screen.getAllByText("NOT RUN").length).toBeGreaterThan(5);
    expect(screen.getByText("LLM provider not configured")).toBeInTheDocument();
  });
});
