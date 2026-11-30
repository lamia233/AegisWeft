import { render, screen } from "@testing-library/react";
import { Pager, RiskBadge, StatusBadge, SyntheticBadge, QueryState } from "./ui";

describe("ui components", () => {
  it("labels synthetic data visibly", () => {
    render(<SyntheticBadge />);
    expect(screen.getByText("SYNTHETIC")).toBeInTheDocument();
  });
  it("hides synthetic badge for real data", () => {
    const { container } = render(<SyntheticBadge show={false} />);
    expect(container).toBeEmptyDOMElement();
  });
  it("shows unanalysed risk when no level", () => {
    render(<RiskBadge level={null} />);
    expect(screen.getByText("unanalysed")).toBeInTheDocument();
  });
  it("renders explicit integration state", () => {
    render(<StatusBadge state="Not Configured" />);
    expect(screen.getByText("Not Configured")).toBeInTheDocument();
  });
  it("QueryState renders loading, error and empty states", () => {
    const { rerender } = render(<QueryState q={{ isLoading: true, error: null }}>x</QueryState>);
    expect(screen.getByRole("status")).toBeInTheDocument();
    rerender(<QueryState q={{ isLoading: false, error: new Error("boom") }}>x</QueryState>);
    expect(screen.getByRole("alert")).toHaveTextContent("boom");
    rerender(<QueryState q={{ isLoading: false, error: null }} empty="Nothing">x</QueryState>);
    expect(screen.getByText("Nothing")).toBeInTheDocument();
  });
  it("pager disables prev on first page", () => {
    render(<Pager page={1} pageSize={10} total={25} onPage={() => {}} />);
    expect(screen.getByText("Prev")).toBeDisabled();
    expect(screen.getByText("Page 1 / 3")).toBeInTheDocument();
  });
});
