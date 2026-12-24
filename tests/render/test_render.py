"""Renderer tests: HTML contract, layout rules, timeline rules and golden PNG frames.

One headless Chrome for the whole module (host RAM is small). Regenerate goldens with
MEMVIZ_UPDATE_GOLDEN=1 pytest tests/render. The slow GIF/MP4 export test runs only with
MEMVIZ_SLOW=1.
"""
import copy
import io
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

pw = pytest.importorskip("playwright.sync_api")
Image = pytest.importorskip("PIL.Image")
ImageChops = pytest.importorskip("PIL.ImageChops")

from memviz_mcu import render  # noqa: E402
from memviz_mcu.render import export  # noqa: E402

HERE = Path(__file__).parent
FIX = HERE / "fixtures"
GOLD = HERE / "golden"
ROOT = HERE.parent.parent
UPDATE = os.environ.get("MEMVIZ_UPDATE_GOLDEN") == "1"
OPTS = {"author": "Ali Ismail"}


def load(name):
    if name == "builder_example":
        return json.loads((ROOT / "tests" / "fixtures" / "model_example.json").read_text())
    return json.loads((FIX / f"{name}.json").read_text())


@pytest.fixture(scope="module")
def browser():
    with pw.sync_playwright() as p:
        b = export._launch(p)
        yield b
        b.close()


@pytest.fixture()
def open_model(browser, tmp_path):
    pages = []

    def _open(model, opts=OPTS, capture=True):
        html = tmp_path / f"m{len(pages)}.html"
        render.write_html(model, html, opts)
        page = browser.new_page(viewport={"width": 1080, "height": 1350}, device_scale_factor=1)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(html.as_uri() + ("?capture" if capture else ""))
        page.wait_for_function("window.memviz !== undefined")
        page.errors = errors
        pages.append(page)
        return page

    yield _open
    for p in pages:
        p.close()


def shot(page, t):
    page.evaluate("t => window.draw(t)", t)
    png = page.screenshot(type="png", clip={"x": 0, "y": 0, "width": 1080, "height": 1350})
    return Image.open(io.BytesIO(png)).convert("RGB")


def diff_stats(a, b):
    d = ImageChops.difference(a, b).convert("L")
    hist = d.histogram()
    total = a.size[0] * a.size[1]
    big = sum(hist[40:]) / total
    mean = sum(i * n for i, n in enumerate(hist)) / total
    return big, mean


# ---------------------------------------------------------------- contract / html

def test_html_is_offline_single_file():
    html = render.build_html(load("example"), OPTS)
    urls = set(re.findall(r"https?://[^\s\"')]+", html))
    assert urls <= {"http://www.w3.org/2000/svg"}, urls
    assert "<link" not in html and "@import" not in html and "@font-face" not in html
    assert "__MEMVIZ_MODEL__" not in html and "__MEMVIZ_OPTIONS__" not in html


def test_script_breakout_is_escaped(open_model):
    m = load("example")
    m["lines"][1] = 'char *s = "</script><b>x</b>";'
    page = open_model(m)
    assert page.errors == []
    assert page.evaluate("window.memviz.rows") > 0


@pytest.mark.parametrize("name", ["example", "crowded", "compare", "verified", "builder_example"])
def test_layout_rules(open_model, name):
    page = open_model(load(name))
    assert page.errors == []
    shot(page, 0)
    rep = page.evaluate("memviz.report()")
    # no text smaller than 16 px at 1080 px width
    small = [t for t in rep["texts"] if t["fs"] < 16]
    assert not small, small[:5]
    # nothing overflows: chips inside blocks, blocks inside the map, rows inside the card
    assert rep["mapBottom"] <= 1350 - 30
    for b in rep["blocks"]:
        assert b["x"] >= rep["map"]["x"] - 0.5 and b["x"] + b["w"] <= rep["map"]["x"] + rep["map"]["w"] + 0.5
        for c in b["chips"]:
            assert b["x"] <= c["x"] and c["x"] + c["w"] <= b["x"] + b["w"], (b["key"], c)
            assert b["y"] <= c["y"] and c["y"] + c["h"] <= b["y"] + b["h"], (b["key"], c)
    card = rep["card"]
    for r in rep["rows"]:
        assert card["y"] < r["y"] and r["y"] + r["h"] <= card["y"] + card["h"]
        assert r["textEnd"] <= card["x"] + card["w"] - 40
    # free gap present and positive
    assert rep["free"]["h"] >= 40


def test_timeline_rules(open_model):
    page = open_model(load("example"))
    m = page.evaluate("({d: memviz.duration, e: memviz.buildEnd, s: memviz.buildStart})")
    assert m["d"] - m["e"] >= 3.0          # finished state held >= 3 s
    assert m["s"] >= 1.0                    # frame 0 .. intro shows the finished diagram
    first, last = shot(page, 0), shot(page, m["d"] - 1 / 30)
    assert diff_stats(first, last)[0] == 0  # frame 0 == finished frame
    empty = shot(page, m["s"] - 0.05)       # reset happened before the build
    assert diff_stats(first, empty)[0] > 0.002


def test_draw_is_deterministic(open_model):
    page = open_model(load("compare"))
    a = shot(page, 8.0)
    shot(page, 20.0)
    b = shot(page, 8.0)
    # identical up to a few anti-aliased pixels from Chrome's filter re-rasterisation
    assert diff_stats(a, b)[0] < 2e-5


def test_at_most_two_chips_in_flight(open_model):
    for name in ("example", "compare", "crowded"):
        page = open_model(load(name))
        d = page.evaluate("memviz.duration")
        t = 0.0
        while t < d:
            page.evaluate("t => window.draw(t)", t)
            flying = page.evaluate("[...document.querySelectorAll('#dyn > g:last-child > g')].filter(g => g.style.display !== 'none').length")
            assert flying <= 2, (name, t, flying)
            t += 1 / 15


def test_badge_only_when_verified(open_model):
    m = load("verified")
    page = open_model(m)
    shot(page, 0)
    assert page.evaluate("memviz.report().badge") is not None
    assert "verified on STM32H573I-DK" in page.text_content("#badge")
    m2 = copy.deepcopy(m)
    m2["verify"]["passed"] = False
    page2 = open_model(m2)
    assert page2.evaluate("memviz.report().badge") is None
    assert page2.query_selector("#badge") is None
    page3 = open_model(load("example"))
    assert page3.query_selector("#badge") is None
    m4 = copy.deepcopy(m)
    m4["verify"]["skipped"] = [{"decl": "local", "reason": "value only in a register"},
                               {"decl": "dyn", "reason": "function never called"}]
    page4 = open_model(m4)
    assert "(2 skipped)" in page4.text_content("#badge")
    m5 = copy.deepcopy(m)
    m5["verify"]["checks"][0]["ok"] = False  # inconsistent input: never show a false 'verified'
    assert open_model(m5).query_selector("#badge") is None


def test_compare_marks_diffs(open_model):
    m = load("compare")
    page = open_model(m)
    shot(page, 0)
    names = sorted(page.evaluate("memviz.report().diffs"))
    assert names == sorted(d["name"] for d in m["compare"]["diffs"])
    red = page.evaluate("""[...document.querySelectorAll('#dyn .chip')].filter(g => g.style.display !== 'none'
        && [...g.querySelectorAll('rect')].some(r => r.getAttribute('stroke') === '#D0342C' && r.getAttribute('opacity') === '1')).length""")
    # chips that moved to another block get a red outline; removed ones are struck through instead
    moved = [d for d in m["compare"]["diffs"] if d["per_compiler"]["clang"]["location"] != "optimised"]
    assert red == len(moved)


def test_not_emitted_is_struck_not_placed(open_model):
    page = open_model(load("example"))
    shot(page, 0)
    rep = page.evaluate("memviz.report()")
    pinned = {p["name"]: p for p in rep["pinned"]}
    assert pinned["static_init"]["strike"]
    labels = [c["label"] for b in rep["blocks"] for c in b["chips"]]
    assert "static_init" not in labels


def test_lines_and_only_decls(open_model):
    page = open_model(load("example"), {"lines": "3-12"})
    rows = page.evaluate("memviz.report().rows")
    assert {r["n"] for r in rows if r["type"] == "line"} <= set(range(3, 13))
    page = open_model(load("example"), {"only_decls": True})
    rows = page.evaluate("memviz.report().rows")
    m = load("example")
    decl_lines = {d["line"] for d in m["decls"]}
    assert all(r["n"] in decl_lines for r in rows if r["type"] == "line")


def test_interactive_tooltip_replay_controls(open_model):
    page = open_model(load("example"), capture=False)
    page.wait_for_timeout(300)
    page.click("#btn-play")  # pause
    assert page.inner_text("#btn-play") == "Play"
    page.evaluate("window.draw(0)")
    page.evaluate("document.getElementById('btn-replay').click()")
    page.wait_for_timeout(100)
    page.click("#btn-play") if page.inner_text("#btn-play") == "Play" else None
    page.select_option("#sel-speed", "4")
    page.wait_for_timeout(int(page.evaluate("memviz.duration") / 4 * 1000) + 800)
    chip = page.query_selector("[data-item]:not([style*='display: none'])")
    chip.hover()
    tip = page.inner_text("#tip")
    assert tip.strip() and ("where" in tip)
    page.click(".row-hit")  # replay one line
    page.wait_for_timeout(200)
    assert page.errors == []


@pytest.mark.parametrize("name,t", [
    ("example", 0.0),       # finished frame (frame 0)
    ("example", 8.0),       # mid-animation, a chip in flight
    ("compare", 0.0),       # compare view, finished
    ("verified", 0.0),      # badge view
    ("crowded", 0.0),       # 300-line file
])
def test_golden(open_model, name, t):
    page = open_model(load(name))
    img = shot(page, t)
    gp = GOLD / f"{name}_{t:05.2f}.png"
    if UPDATE or not gp.exists():
        GOLD.mkdir(parents=True, exist_ok=True)
        img.save(gp, optimize=True)
        if not UPDATE:
            pytest.skip(f"golden created: {gp}")
    gold = Image.open(gp).convert("RGB")
    assert gold.size == img.size
    big, mean = diff_stats(gold, img)
    assert big < 0.003 and mean < 1.0, f"{name}@{t}: {big:.4%} pixels differ, mean {mean:.2f}"


@pytest.mark.skipif(os.environ.get("MEMVIZ_SLOW") != "1", reason="slow export; set MEMVIZ_SLOW=1")
def test_export_gif_mp4(tmp_path):
    html = tmp_path / "ex.html"
    render.write_html(load("example"), html, OPTS)
    res = export.export_video(html, gif=tmp_path / "a.gif", mp4=tmp_path / "a.mp4")
    assert res["gif_bytes"] < 5 * 1024 * 1024
    assert res["mp4_bytes"] > 0
    probe = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries",
                            "stream=codec_name,pix_fmt,width,height", "-of", "json", str(tmp_path / "a.mp4")],
                           capture_output=True, text=True, check=True)
    st = json.loads(probe.stdout)["streams"][0]
    assert (st["codec_name"], st["pix_fmt"], st["width"], st["height"]) == ("h264", "yuv420p", 1080, 1350)
    # GIF frame 0 shows the finished diagram
    gif = Image.open(tmp_path / "a.gif")
    assert gif.size[0] == res["gif_width"]
    f0 = gif.convert("RGB")
    with export.open_page(html) as page:
        fin = Image.open(io.BytesIO(export.shot(page, 0))).convert("RGB").resize(f0.size, Image.LANCZOS)
    assert diff_stats(fin, f0)[1] < 6.0
