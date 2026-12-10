"""memviz renderer: JSON model -> self-contained HTML page, plus GIF/MP4 export.

The renderer reads only the JSON model (docs/MODEL.md). Entry point used by the CLI:

    render.run(model, {"html": path, "gif": path|None, "mp4": path|None,
                       "size": "1080x1350", "title": str, "author": str,
                       "lines": "1-40"|None, "only_decls": bool})
"""
from __future__ import annotations

import json
from pathlib import Path

TEMPLATE = Path(__file__).with_name("template.html")


def _json_for_script(obj) -> str:
    # Safe inside <script type="application/json">: no "</" sequences.
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")


def page_options(opts: dict | None) -> dict:
    """Translate CLI options into the page options the template understands."""
    opts = opts or {}
    out = {}
    for key in ("title", "author", "subtitle"):
        if opts.get(key):
            out[key] = str(opts[key])
    lines = opts.get("lines")
    if lines:
        if isinstance(lines, str):
            a, _, b = lines.partition("-")
            lo, hi = int(a or 1), int(b or a)
        else:
            lo, hi = int(lines[0]), int(lines[1])
        out["lines"] = [min(lo, hi), max(lo, hi)]
    if opts.get("only_decls"):
        out["onlyDecls"] = True
    return out


def build_html(model: dict, opts: dict | None = None) -> str:
    html = TEMPLATE.read_text(encoding="utf-8")
    html = html.replace("__MEMVIZ_MODEL__", _json_for_script(model), 1)
    html = html.replace("__MEMVIZ_OPTIONS__", _json_for_script(page_options(opts)), 1)
    return html


def write_html(model: dict, path, opts: dict | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(build_html(model, opts), encoding="utf-8")
    return path


def run(model: dict, opts: dict | None = None) -> dict:
    """Write the HTML page and, if asked, the GIF and MP4. Returns written paths and sizes."""
    opts = dict(opts or {})
    result = {}
    html = opts.get("html")
    tmp_html = None
    if not html and (opts.get("gif") or opts.get("mp4")):
        import tempfile
        tmp_html = Path(tempfile.mkdtemp(prefix="memviz-")) / "memviz.html"
        html = tmp_html
    if html:
        result["html"] = str(write_html(model, html, opts))
    if opts.get("gif") or opts.get("mp4"):
        from .export import export_video
        result.update(export_video(html, gif=opts.get("gif"), mp4=opts.get("mp4"), size=opts.get("size")))
    if tmp_html is not None:
        tmp_html.unlink(missing_ok=True)
        tmp_html.parent.rmdir()
    return result
