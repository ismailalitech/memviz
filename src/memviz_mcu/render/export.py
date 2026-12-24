"""Headless capture of the memviz page (Playwright + system Chrome) and ffmpeg encoding.

Frames are taken with window.draw(t) at 30 fps (deterministic, no rAF timing) and
streamed straight into ffmpeg (lossless intermediate in a temp dir), so no PNG
sequence is kept on disk. One browser at a time.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

GIF_LIMIT = 5 * 1024 * 1024
W, H = 1080, 1350


def _launch(p):
    kw = {"headless": True, "args": ["--disable-gpu", "--font-render-hinting=none", "--hide-scrollbars"]}
    try:
        return p.chromium.launch(channel="chrome", **kw)
    except Exception:
        return p.chromium.launch(**kw)


@contextmanager
def open_page(html_path, scale: float = 1.0):
    """Yield a Playwright page showing the HTML in capture mode."""
    from playwright.sync_api import sync_playwright
    url = Path(html_path).resolve().as_uri() + "?capture"
    with sync_playwright() as p:
        browser = _launch(p)
        try:
            page = browser.new_page(viewport={"width": W, "height": H}, device_scale_factor=scale)
            page.goto(url)
            page.wait_for_function("window.memviz !== undefined && typeof window.draw === 'function'")
            yield page
        finally:
            browser.close()


def shot(page, t: float) -> bytes:
    page.evaluate("t => window.draw(t)", t)
    return page.screenshot(type="png", clip={"x": 0, "y": 0, "width": W, "height": H})


def _parse_size(size):
    if not size:
        return W, H
    if isinstance(size, str):
        a, _, b = size.lower().partition("x")
        return int(a), int(b)
    return int(size[0]), int(size[1])


def _gif(src, out, width, fps):
    vf = (f"fps={fps},scale={width}:-2:flags=lanczos,split[a][b];"
          "[a]palettegen=max_colors=96:stats_mode=diff[p];"
          "[b][p]paletteuse=dither=none:diff_mode=rectangle")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(src), "-vf", vf, "-loop", "0", str(out)], check=True)
    return os.path.getsize(out)


def export_video(html_path, gif=None, mp4=None, size=None, fps: int = 30) -> dict:
    """Capture the page and write GIF and/or MP4. Returns paths and byte sizes."""
    if not shutil.which("ffmpeg"):
        raise RuntimeError("ffmpeg not found: install ffmpeg to export GIF/MP4")
    out_w, out_h = _parse_size(size)
    tmp = Path(tempfile.mkdtemp(prefix="memviz-cap-"))
    master = tmp / "master.mkv"
    result = {}
    try:
        with open_page(html_path) as page:
            duration = page.evaluate("window.memviz.duration")
            n = int(round(duration * fps)) + 1
            enc = subprocess.Popen(
                ["ffmpeg", "-y", "-loglevel", "error", "-f", "image2pipe", "-framerate", str(fps), "-c:v", "png",
                 "-i", "-", "-c:v", "libx264rgb", "-preset", "ultrafast", "-qp", "0", str(master)],
                stdin=subprocess.PIPE)
            try:
                for i in range(n):
                    enc.stdin.write(shot(page, i / fps))
            finally:
                enc.stdin.close()
                enc.wait()
            if enc.returncode:
                raise RuntimeError("ffmpeg failed while encoding frames")
        result["duration"] = duration
        if mp4:
            vf = [] if (out_w, out_h) == (W, H) else ["-vf", f"scale={out_w}:{out_h}:flags=lanczos"]
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(master), *vf, "-c:v", "libx264",
                            "-preset", "veryfast", "-crf", "18", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
                            str(mp4)], check=True)
            result["mp4"] = str(mp4)
            result["mp4_bytes"] = os.path.getsize(mp4)
        if gif:
            # SPEC: 12 fps, 864 px; if over 5 MB lower the width, then the fps.
            tries = [(864, 12), (756, 12), (648, 12), (648, 10), (540, 10), (540, 8)]
            for width, gfps in tries:
                sz = _gif(master, gif, width, gfps)
                if sz < GIF_LIMIT:
                    break
            result.update(gif=str(gif), gif_bytes=sz, gif_width=width, gif_fps=gfps)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return result


def stills(html_path, times, out_dir, prefix="frame") -> list[str]:
    """Save PNG stills at the given export times (seconds)."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    with open_page(html_path) as page:
        for t in times:
            p = out_dir / f"{prefix}_{t:06.2f}.png"
            p.write_bytes(shot(page, t))
            paths.append(str(p))
    return paths
