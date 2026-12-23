import { build } from "esbuild";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const result = await build({
  entryPoints: [path.join(here, "src/main.js")],
  bundle: true,
  minify: true,
  format: "iife",
  platform: "browser",
  target: ["es2022"],
  write: false,
});

const js = result.outputFiles[0].text.replace(/<\/script>/gi, "<\\/script>");
const html = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Home Vault</title>
<style>
*{box-sizing:border-box}
body{margin:0;padding:12px;background:var(--color-background-primary,#f5f7f6);color:var(--color-text-primary,#142b28);font-family:var(--font-sans,-apple-system,BlinkMacSystemFont,system-ui,sans-serif);font-size:14px;line-height:1.45}
.hv-card{background:var(--color-background-secondary,#fff);border:1px solid var(--color-border-primary,#dce3e0);border-radius:14px;padding:16px;max-width:560px;margin:0 auto}
.hv-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px}
.hv-brand{display:flex;align-items:center;gap:10px}
.hv-icon{font-size:20px;line-height:1}
.hv-title{font-weight:700;font-size:15px}
.hv-sub{font-size:12px;color:var(--color-text-secondary,#546763)}
.hv-reason{margin:0 0 8px;padding:8px 10px;border-radius:8px;background:var(--color-background-tertiary,#eef5f2);font-size:13px}
.hv-note{margin:0 0 12px;font-size:12px;color:var(--color-text-secondary,#546763)}
.hv-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
@media(max-width:440px){.hv-grid{grid-template-columns:1fr}}
.hv-field{display:block;margin-bottom:10px}
.hv-field>span{display:block;font-size:12px;font-weight:600;margin-bottom:4px}
.hv-field input,.hv-field select{width:100%;padding:8px 10px;border-radius:8px;border:1px solid var(--color-border-primary,#c6d3ce);background:var(--color-background-primary,#fafcfb);color:var(--color-text-primary,#142b28);font:inherit}
.hv-hint{display:block;font-size:11px;color:var(--color-text-secondary,#5f716d);margin-top:3px}
.hv-details{margin:6px 0 10px;font-size:12px}
.hv-details summary{cursor:pointer;font-weight:600;color:var(--color-text-secondary,#3f5d56);margin-bottom:6px}
.hv-section{margin:10px 0}
.hv-section-title{font-size:12px;font-weight:600;margin-bottom:6px}
.hv-chips{display:flex;flex-wrap:wrap;gap:6px}
.hv-chip{display:inline-flex;align-items:center;gap:5px;padding:5px 9px;border-radius:999px;border:1px solid var(--color-border-primary,#c6d3ce);font-size:12px;cursor:pointer;user-select:none}
.hv-chip.on{border-color:#0b5d50;background:rgba(11,93,80,.12);font-weight:600}
.hv-chip input{margin:0;accent-color:#0b5d50}
.hv-actions{display:flex;gap:8px;margin-top:14px;flex-wrap:wrap}
button{font:inherit;font-weight:600;border-radius:9px;padding:8px 14px;cursor:pointer;border:1px solid transparent}
button:disabled{opacity:.55;cursor:default}
.hv-btn-primary{background:#0b5d50;color:#fff}
.hv-btn-secondary{background:var(--color-background-tertiary,#e7efec);color:var(--color-text-primary,#142b28);border-color:var(--color-border-primary,#c6d3ce)}
.hv-btn-ghost{background:transparent;color:var(--color-text-secondary,#49605b);border-color:var(--color-border-primary,#c6d3ce)}
.hv-btn-danger{background:#a63829;color:#fff}
.hv-btn-sm{padding:6px 10px;font-size:12px}
.hv-btn-xs{padding:4px 8px;font-size:11px}
.hv-error{margin-top:10px;padding:8px 10px;border-radius:8px;background:rgba(166,56,41,.12);color:#a63829;font-size:12px;font-weight:600}
.hv-ok{padding:10px 12px;border-radius:10px;background:rgba(11,93,80,.12);color:#0b5d50;font-weight:600;margin-bottom:8px}
.hv-list{display:flex;flex-direction:column;gap:8px}
.hv-row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 10px;border-radius:10px;border:1px solid var(--color-border-primary,#dce3e0);background:var(--color-background-primary,#fafcfb)}
.hv-row-name{font-weight:650;font-size:13px;display:flex;align-items:center;gap:6px}
.hv-row-meta{font-size:11px;color:var(--color-text-secondary,#5b6e6a);word-break:break-word}
.hv-row-btns{display:flex;gap:6px;flex-shrink:0}
.hv-badge{font-size:10px;font-weight:700;padding:2px 6px;border-radius:999px;background:var(--color-background-tertiary,#e5ece9);color:var(--color-text-secondary,#3f5d56)}
.hv-badge.ok{background:rgba(11,93,80,.14);color:#0b5d50}
.hv-badge.warn{background:rgba(166,56,41,.14);color:#a63829}
.hv-foot-bar{display:flex;justify-content:space-between;margin-top:14px;padding-top:10px;border-top:1px solid var(--color-border-primary,#dce3e0)}
.hv-link-box code{display:block;padding:8px 10px;border-radius:8px;background:var(--color-background-primary,#f0f4f2);font-size:12px;word-break:break-all}
.hv-status-pill{margin-top:12px;font-size:12px;font-weight:600;color:var(--color-text-secondary,#3f5d56)}
</style>
<div id="root"></div>
<script>${js}</script>
</html>
`;

const out = path.resolve(here, "../mcp_app.html");
fs.writeFileSync(out, html, "utf8");
console.log("Built", out, "bytes:", Buffer.byteLength(html));
