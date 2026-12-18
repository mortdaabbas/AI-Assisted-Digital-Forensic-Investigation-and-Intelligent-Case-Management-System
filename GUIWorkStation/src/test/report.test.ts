import { describe, expect, it } from "vitest";
import { buildReportHtml } from "@/lib/report";

describe("report builder", () => {
  it("escapes evidence text and structure in generated HTML", () => {
    const html = buildReportHtml({
      title: "Test <script>alert(1)</script>",
      subtitle: "Event Log · single",
      accent: "coral",
      sections: [
        {
          heading: "Summary",
          rows: [
            ["Verdict", "MALICIOUS"],
            ["Command", "<img src=x onerror=alert(1)>"],
          ],
        },
        { heading: "Payload", json: { note: "</pre><script>bad()</script>" } },
      ],
    });

    expect(html).toContain("<!doctype html>");
    expect(html).toContain("AI-Assisted Digital Forensic Investigation and Intelligent Case Management System");
    expect(html).toContain("Test &lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(html).not.toContain("<script>bad()</script>");
    expect(html).toContain("&lt;/pre&gt;&lt;script&gt;bad()&lt;/script&gt;");
    expect(html).toContain("No data was uploaded automatically.");
  });

  it("keeps section ordering and renders optional body text", () => {
    const html = buildReportHtml({
      title: "Machine Test Report",
      accent: "amber",
      sections: [
        { heading: "First", body: "Unavailable source: no volatility" },
        { heading: "Second", rows: [["Risk", 72.5]] },
      ],
    });
    expect(html.indexOf("First")).toBeLessThan(html.indexOf("Second"));
    expect(html).toContain("Unavailable source: no volatility");
    expect(html).toContain("#f5b955");
  });
});
