import { describe, expect, it, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { LabelBadge, ValidationBadge, VerdictBadge } from "@/components/ui/Badge";
import { RiskMeter } from "@/components/ui/Meter";
import { NotFound } from "@/pages/NotFound";
import { Welcome } from "@/pages/Welcome";

describe("badge & meter primitives", () => {
  it("renders verdict, label and validation states honestly", () => {
    render(
      <div>
        <VerdictBadge verdict="MALICIOUS" />
        <VerdictBadge verdict={null} />
        <LabelBadge label={1} />
        <LabelBadge label={null} />
        <ValidationBadge status="validated_oof" />
        <ValidationBadge status="failed_test" />
        <ValidationBadge status="unvalidated" />
      </div>,
    );
    expect(screen.getByText("MALICIOUS")).toBeInTheDocument();
    expect(screen.getByText("UNSCORED")).toBeInTheDocument();
    expect(screen.getByText("Ground truth · malicious")).toBeInTheDocument();
    expect(screen.getByText("Unlabelled")).toBeInTheDocument();
    expect(screen.getByText("OOF validated")).toBeInTheDocument();
    expect(screen.getByText("Failed test")).toBeInTheDocument();
    expect(screen.getByText("Unvalidated")).toBeInTheDocument();
  });

  it("draws the 55/65/80 threshold markers and clamps risk width", () => {
    const { container } = render(<RiskMeter value={140} />);
    const fill = container.querySelector(".bg-gradient-to-r");
    expect(fill).toHaveStyle({ width: "100%" });
    expect(container.querySelectorAll("span.absolute.inset-y-0")).toHaveLength(3);
  });
});

describe("not found and welcome screens", () => {
  it("offers navigation back from an unknown route", () => {
    render(
      <MemoryRouter>
        <NotFound />
      </MemoryRouter>,
    );
    expect(screen.getByText("This corridor is not on the map")).toBeInTheDocument();
    expect(screen.getAllByRole("link").length).toBeGreaterThan(0);
  });

  it("shows branding, credits and enters on click or Enter", () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({ ok: false, status: 503, json: async () => ({}) })),
    );
    const onEnter = vi.fn();
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <Welcome onEnter={onEnter} />
      </QueryClientProvider>,
    );
    expect(screen.getByText("AI-Assisted Digital Forensic Investigation and Intelligent Case Management System · 1.2.0beta.2")).toBeInTheDocument();
    expect(screen.getByText(/Abdullah Fadil Korjy/)).toBeInTheDocument();
    expect(screen.getByText(/Mortada Abbas Fadil/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Abdullah Fadil Korjy" })).toHaveAttribute(
      "href",
      "https://github.com/lllFreemanlll",
    );
    expect(screen.getByRole("link", { name: "Mortada Abbas Fadil" })).toHaveAttribute(
      "href",
      "https://github.com/mortdaabbas",
    );
    fireEvent.keyDown(window, { key: "Enter" });
    expect(onEnter).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: /Enter Workstation/i }));
    expect(onEnter).toHaveBeenCalledTimes(2);
    vi.unstubAllGlobals();
  });
});
