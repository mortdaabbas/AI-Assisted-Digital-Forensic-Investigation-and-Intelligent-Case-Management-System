function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export interface ReportSection {
  heading: string;
  rows?: Array<[string, unknown]>;
  body?: string;
  json?: unknown;
}

export function buildReportHtml(options: {
  title: string;
  subtitle?: string;
  generatedAt?: string;
  accent?: "pulse" | "coral" | "amber" | "mint";
  sections: ReportSection[];
}): string {
  const accent = {
    pulse: "#4ed2e4",
    coral: "#ff6b6b",
    amber: "#f5b955",
    mint: "#5fe3b0",
  }[options.accent || "pulse"];

  const sections = options.sections
    .map((section) => {
      const rows = section.rows?.length
        ? `<table><tbody>${section.rows
            .map(
              ([label, value]) =>
                `<tr><th>${escapeHtml(label)}</th><td>${escapeHtml(
                  typeof value === "object" && value !== null ? JSON.stringify(value) : value,
                )}</td></tr>`,
            )
            .join("")}</tbody></table>`
        : "";
      const body = section.body ? `<p>${escapeHtml(section.body)}</p>` : "";
      const json = section.json !== undefined ? `<pre>${escapeHtml(JSON.stringify(section.json, null, 2))}</pre>` : "";
      return `<section><h2>${escapeHtml(section.heading)}</h2>${body}${rows}${json}</section>`;
    })
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(options.title)}</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; background: #050910; color: #e7eef8; font: 14px/1.6 "Segoe UI", system-ui, sans-serif; }
  main { max-width: 980px; margin: 0 auto; padding: 40px 28px 64px; }
  header { border-bottom: 2px solid ${accent}; padding-bottom: 18px; margin-bottom: 26px; }
  .brand { font: 600 11px/1.4 ui-monospace, Consolas, monospace; letter-spacing: .2em; text-transform: uppercase; color: ${accent}; }
  h1 { margin: 8px 0 4px; font-size: 26px; }
  .meta { color: #9fb2cb; font-size: 12px; }
  section { margin: 22px 0; padding: 18px 20px; border: 1px solid #1b3350; border-radius: 12px; background: #0a1422; }
  h2 { margin: 0 0 10px; font-size: 15px; color: ${accent}; font-family: ui-monospace, Consolas, monospace; letter-spacing: .04em; text-transform: uppercase; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid #13253b; vertical-align: top; }
  th { width: 210px; color: #9fb2cb; font-weight: 600; }
  td { font-family: ui-monospace, Consolas, monospace; font-size: 12px; word-break: break-word; }
  p { margin: 6px 0; color: #c9d7e9; }
  pre { margin: 10px 0 0; padding: 14px; background: #040a12; border: 1px solid #13253b; border-radius: 8px; overflow-x: auto; font: 11.5px/1.65 ui-monospace, Consolas, monospace; color: #c9d7e9; }
  footer { margin-top: 34px; color: #546780; font-size: 11px; border-top: 1px solid #13253b; padding-top: 14px; }
</style>
</head>
<body>
<main>
  <header>
    <div class="brand">AI-Assisted Digital Forensic Investigation and Intelligent Case Management System · Forensic Workstation</div>
    <h1>${escapeHtml(options.title)}</h1>
    <div class="meta">${escapeHtml(options.subtitle || "")}${options.generatedAt ? ` · ${escapeHtml(options.generatedAt)}` : ""}</div>
  </header>
  ${sections}
  <footer>Generated locally by AI-Assisted Digital Forensic Investigation and Intelligent Case Management System 1.2.0beta.2. Reports may contain sensitive host evidence; review before sharing. No data was uploaded automatically.</footer>
</main>
</body>
</html>`;
}

export function downloadTextFile(fileName: string, content: string, mime = "text/plain"): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.click();
  URL.revokeObjectURL(url);
}
