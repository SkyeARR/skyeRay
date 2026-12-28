#!/usr/bin/env python3
"""Playwright capture of the loopback dashboard. Optional (VERIFY_BROWSER=1)."""
from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--url-file", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--server-pid", default="")
    args = p.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    text = Path(args.url_file).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"dashboard=(http://127\.0\.0\.1:\d+/#token=[0-9a-f]+)", text)
    if not m:
        raise SystemExit("no dashboard url")
    url = m.group(1)
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        (out / "capture-report.json").write_text(json.dumps({"skipped": "playwright not installed"}))
        return 0
    report = {"checks": {}, "requests": [], "console": [], "inspector_hashes": {}}
    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=["--use-gl=swiftshader"])
        page = browser.new_page()
        page.on("console", lambda msg: report["console"].append(msg.text))
        page.on("request", lambda req: report["requests"].append(req.url))
        page.goto(url, wait_until="networkidle")
        time.sleep(2)
        report["checks"]["dom_has_no_token"] = "token=" not in page.url
        report["checks"]["same_origin"] = all(
            u.startswith("http://127.0.0.1") or u.startswith("blob:") or u.startswith("data:")
            for u in report["requests"]
        )
        page.screenshot(path=str(out / "01-stage.png"))
        page.keyboard.press("2")
        page.screenshot(path=str(out / "02-flat.png"))
        page.locator("#chain-list li").first.click()
        time.sleep(0.5)
        body = page.locator("#inspector-body").inner_text()
        report["inspector_text"] = body
        hs = re.findall(r"[0-9a-f]{64}", body)
        report["inspector_hashes"] = hs[:4]
        report["checks"]["inspector_open"] = "entry_hash" in body or "id " in body
        page.screenshot(path=str(out / "03-inspector.png"))
        page.keyboard.press("Control+k")
        report["checks"]["palette"] = page.locator("#palette").is_visible()
        page.keyboard.press("Escape")
        note = page.locator("#stage-note").inner_text()
        report["stage_note"] = note
        report["checks"]["idle_or_work"] = "hash work" in note.lower()
        report["checks"]["console_errors"] = not any("error" in c.lower() for c in report["console"])
        page.screenshot(path=str(out / "04-end.png"))
        browser.close()
    (out / "capture-report.json").write_text(json.dumps(report, indent=2))
    return 0 if all(report["checks"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
