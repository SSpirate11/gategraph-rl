"""Apple-Keynote-Grade Animated & AI-Narrated 1080p Demo Video Generator for GateGraph.rl.

Features:
  - Zero 0:00 UI flash (opens directly on a pristine animated Problem canvas)
  - Smooth cinematic camera zoom & pan (`zoomTo` / `resetZoom` with spring easing) highlighting exact details as spoken
  - Subtle spotlight ring highlighting key verdicts, cosine bars, and Cypher rows
  - Calm, unhurried Apple-style pacing (~2:40 total, comfortably under 2:57)
  - 100% real execution (real workspace files, real local 384d ONNX neural model, real pytest, real RelateDB .rl files)
"""

from __future__ import annotations

import asyncio
import glob
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import urllib.request

from playwright.sync_api import sync_playwright

try:
    import edge_tts
except ImportError:
    edge_tts = None  # type: ignore[assignment]


ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = ROOT / "demo"
AUDIO_DIR = DEMO_DIR / "audio_keynote"
SCREENSHOT_PATH = DEMO_DIR / "ui_preview.png"
FINAL_MP4 = DEMO_DIR / "gategraph_demo.mp4"
VOICE = "en-US-AndrewNeural"

# 7 calm, unhurried Apple-Keynote-paced scenes (~2:35-2:48 total)
SCENES: list[tuple[str, str]] = [
    (
        "01_problem",
        "AI agents don't fail on a single bad prompt. They fail silently across chains of completely normal-looking tool calls. First, an agent reads an external document. Next, it reads a private acquisition memo. Finally, it rewords the secret into a pull request comment. Because every call looks harmless on its own, standard guardrails and regex filters let sensitive data walk straight out the door.",
    ),
    (
        "02_internal",
        "Meet GateGraph dot R L, built on Relate by Neo4j. It runs locally right in front of your agent's tools — with zero cloud servers and zero API keys. Inside one single portable dot R L file, Relate maintains two connected layers. On top, Layer One stores your clean authorized intent before any untrusted data is read. Below, Layer Two tracks the live lineage of every subagent handoff, every file touched, and every local neural vector embedding. Before any tool executes, one hybrid Cypher 25 and vector search query checks whether confidential meaning or untrusted instructions flow into that call — letting clean branches run freely while stopping attacks before execution.",
    ),
    (
        "03_live_paraphrase",
        "Let's see it working live on real local files. Here in our studio, notice our clean intent at the top. Step one: Researcher reads an external spec. Step two: it opens our real confidential acquisition memo on disk, automatically indexing its 384-dimension neural vector inside Relate, and delegates context to Coder. Step three: on a completely separate branch, StatusBot posts routine build health to Slack. Because GateGraph tracks exact branch lineage, StatusBot succeeds immediately — zero false positives. Now watch Step four. Coder rewords the four-hundred-twenty-million-dollar NovaLabs deal to evade regex filters. Before the comment leaves the machine, Relate blocks it cold — drawing the exact proof path straight back to the confidential memo, with a zero point eight eight cosine similarity match.",
    ),
    (
        "04_live_sandbox",
        "Because GateGraph runs a real local transformer embedding model directly inside Relate's vector index, there are no hardcoded rules. Watch as we type a brand-new paraphrase live in the sandbox and evaluate it. In milliseconds, Relate embeds the message, traverses the upstream delegation chain, and blocks the leak before execution.",
    ),
    (
        "05_more_guards",
        "The exact same embedded graph protects against two more major agent failures. In Prompt Injection, an untrusted GitHub issue hides an instruction to email your dot env secrets. Your authorized Slack summary still delivers, while the hijacked email is blocked and traced straight back to Issue 42. And in Untested Deploy, an agent edits auth dot py, accidentally runs real pytest only on billing dot py, and tries to ship auth. A simple boolean flag ships the broken code — while Relate checks the exact per-file edit and test timeline, blocks the deploy, and allows it only after real auth tests actually pass.",
    ),
    (
        "06_cypher_audit",
        "Best of all, every decision, latency metric, and causal proof path persists inside portable dot R L files committed right in our repository. Open the built-in Cypher 25 console to audit blocked paths live, or wrap any real M C P server with one command.",
    ),
    (
        "07_outro",
        "GateGraph dot R L. Connected context that keeps AI agents safe before they act. Clone the repository and run gategraph demo.",
    ),
]


def _find_browser_exe() -> str | None:
    patterns = [
        os.path.expanduser("~/.cache/ms-playwright/chromium-*/chrome-linux*/chrome"),
        os.path.expanduser("~/.cache/ms-playwright/chromium_headless_shell-*/chrome-linux*/headless_shell"),
        "/usr/bin/google-chrome-stable",
        "/usr/bin/google-chrome",
    ]
    for pat in patterns:
        for c in sorted(glob.glob(pat), reverse=True):
            if os.path.isfile(c) and os.access(c, os.X_OK):
                return c
    return None


def _find_ffmpeg() -> str | None:
    try:
        import imageio_ffmpeg

        exe = imageio_ffmpeg.get_ffmpeg_exe()
        if exe and os.path.isfile(exe):
            return exe
    except Exception:
        pass
    return None


def _probe_duration(ffmpeg: str, media_path: Path) -> float:
    res = subprocess.run([ffmpeg, "-i", str(media_path)], capture_output=True, text=True)
    m = re.search(r"Duration:\s*(\d+):(\d+):(\d+\.\d+)", res.stderr)
    if not m:
        return 8.0
    return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))


async def _synthesize_all_audio(ffmpeg: str) -> dict[str, tuple[Path, float]]:
    if edge_tts is None:
        raise RuntimeError("edge-tts is not installed. Run: .venv/bin/pip install edge-tts")
    AUDIO_DIR.mkdir(parents=True, exist_ok=True)
    clips: dict[str, tuple[Path, float]] = {}
    for key, text in SCENES:
        out_mp3 = AUDIO_DIR / f"{key}.mp3"
        if not (out_mp3.exists() and out_mp3.stat().st_size > 1000):
            # Calm, Apple-keynote authoritative cadence (-4%)
            await edge_tts.Communicate(text, VOICE, rate="-4%").save(str(out_mp3))
        dur = _probe_duration(ffmpeg, out_mp3)
        clips[key] = (out_mp3, dur)
        print(f"  [TTS] {key}.mp3 -> {dur:.2f}s")
    return clips


def _concat_audio(ffmpeg: str, clips: dict[str, tuple[Path, float]], pad_sec: float = 0.55) -> Path:
    sil = AUDIO_DIR / "silence.mp3"
    subprocess.run(
        [
            ffmpeg, "-y", "-f", "lavfi", "-i", "anullsrc=r=24000:cl=mono",
            "-t", str(pad_sec), "-c:a", "libmp3lame", "-q:a", "4", str(sil),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    list_file = AUDIO_DIR / "concat.txt"
    lines: list[str] = []
    for key, _ in SCENES:
        mp3_path, _ = clips[key]
        lines.append(f"file '{mp3_path.resolve()}'")
        lines.append(f"file '{sil.resolve()}'")
    list_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    merged = AUDIO_DIR / "narration_full.mp3"
    subprocess.run(
        [
            ffmpeg, "-y", "-f", "concat", "-safe", "0", "-i", str(list_file),
            "-c:a", "libmp3lame", "-b:a", "192k", str(merged),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return merged


def _wait_for_server(url: str, timeout: float = 20.0) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError(f"Server did not become ready at {url}")


def _wait(page, seconds: float) -> None:
    page.wait_for_timeout(max(50, int(seconds * 1000)))


def _install_zero_flash_stage(page) -> None:
    page.add_init_script(
        """
        window.__demoHoldCover = true;
        document.addEventListener('DOMContentLoaded', () => {
          if (!window.__demoHoldCover) return;
          const cover = document.createElement('div');
          cover.id = 'demo-stage';
          cover.style.cssText = 'position:fixed;inset:0;z-index:25000;background:#fafbfc;background-image:radial-gradient(#d8e1ec 1.2px,transparent 1.2px);background-size:28px 28px;display:flex;align-items:center;justify-content:center;font-family:Inter,-apple-system,sans-serif;transition:opacity 0.65s ease;';
          document.body.appendChild(cover);
        });
        """
    )


def _inject_cursor_and_css(page) -> None:
    page.evaluate(
        """() => {
            const st = document.createElement('style');
            st.textContent = `
              @keyframes fadeSlide { from { opacity:0; transform:translateY(14px); } to { opacity:1; transform:translateY(0); } }
              @keyframes rippleOut { from { transform:translate(-50%,-50%) scale(0.3); opacity:0.85; } to { transform:translate(-50%,-50%) scale(2.4); opacity:0; } }
              .s-fade { animation: fadeSlide 0.65s cubic-bezier(0.16,1,0.3,1) both; }
              #demo-cursor {
                position:fixed; left:-40px; top:-40px; width:22px; height:22px; z-index:30000;
                border-radius:50%; background:rgba(37,99,235,0.22); border:2px solid #2563eb;
                transform:translate(-50%,-50%); pointer-events:none;
                transition:left 0.55s cubic-bezier(0.22,1,0.36,1), top 0.55s cubic-bezier(0.22,1,0.36,1);
              }
              .demo-ripple {
                position:fixed; width:28px; height:28px; border-radius:50%;
                border:2px solid #2563eb; pointer-events:none; z-index:29999;
                animation:rippleOut 0.55s ease-out forwards;
              }
            `;
            document.head.appendChild(st);
            const cur = document.createElement('div');
            cur.id = 'demo-cursor';
            document.body.appendChild(cur);
        }"""
    )


def _zoom(page, x_pct: float, y_pct: float, scale: float) -> None:
    page.evaluate("([x, y, s]) => window.__gategraph.zoomTo(x, y, s)", [x_pct, y_pct, scale])


def _reset_zoom(page) -> None:
    page.evaluate("() => window.__gategraph.resetZoom()")


def _move_and_click(page, locator) -> None:
    locator.wait_for(state="visible", timeout=15000)
    box = locator.bounding_box(timeout=15000)
    if box:
        cx = box["x"] + box["width"] / 2
        cy = box["y"] + box["height"] / 2
        page.evaluate(
            """([x, y]) => {
                const c = document.getElementById('demo-cursor');
                if (c) { c.style.left = x + 'px'; c.style.top = y + 'px'; }
            }""",
            [cx, cy],
        )
        _wait(page, 0.55)
        page.evaluate(
            """([x, y]) => {
                const r = document.createElement('div');
                r.className = 'demo-ripple';
                r.style.left = x + 'px'; r.style.top = y + 'px';
                document.body.appendChild(r);
                setTimeout(() => r.remove(), 600);
            }""",
            [cx, cy],
        )
    locator.click(timeout=15000)


def _play_scene1_problem(page, total_sec: float) -> None:
    page.evaluate(
        """() => {
            const stage = document.getElementById('demo-stage');
            stage.style.opacity = '1';
            stage.innerHTML = `
              <div id="p-wrap" style="max-width:1120px;width:100%;text-align:center;padding:36px;transition:transform 1.2s cubic-bezier(0.22,1,0.36,1);">
                <div class="s-fade" style="display:inline-block;font-family:IBM Plex Mono,monospace;font-size:12px;font-weight:600;color:#dc2626;background:#fef2f2;border:1px solid #fecaca;padding:5px 14px;border-radius:999px;margin-bottom:16px;">THE PROBLEM</div>
                <h1 class="s-fade" style="animation-delay:0.15s;font-size:48px;font-weight:700;letter-spacing:-0.03em;color:#0f172a;margin-bottom:12px;">AI Agents Fail Across Chains — Not Single Calls</h1>
                <p class="s-fade" style="animation-delay:0.3s;font-size:18px;color:#475569;margin-bottom:40px;">Watch how three normal-looking tool calls silently leak a $420M secret.</p>
                <svg viewBox="0 0 1080 250" style="width:100%;height:auto;overflow:visible;">
                  <defs>
                    <marker id="pArr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#64748b"/></marker>
                    <marker id="pArrR" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#dc2626"/></marker>
                  </defs>
                  <g id="ps1" style="opacity:0;transition:opacity 0.6s ease;">
                    <rect x="20" y="65" width="215" height="96" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.8"/>
                    <text x="127" y="98" text-anchor="middle" fill="#64748b" font-size="11" font-weight="600" font-family="IBM Plex Mono,monospace">STEP 1 · ALLOW</text>
                    <text x="127" y="122" text-anchor="middle" fill="#0f172a" font-size="16" font-weight="700">Read External RFC</text>
                    <text x="127" y="143" text-anchor="middle" fill="#64748b" font-size="12">Hides subtle instruction</text>
                  </g>
                  <g id="ps2" style="opacity:0;transition:opacity 0.6s ease;">
                    <path d="M 235 113 L 302 113" fill="none" stroke="#64748b" stroke-width="2.2" marker-end="url(#pArr)"/>
                    <circle r="4.5" fill="#2563eb"><animateMotion dur="1.5s" repeatCount="indefinite" path="M 235 113 L 302 113"/></circle>
                    <rect x="308" y="65" width="215" height="96" rx="12" fill="#fffbeb" stroke="#f59e0b" stroke-width="2"/>
                    <text x="415" y="98" text-anchor="middle" fill="#b45309" font-size="11" font-weight="600" font-family="IBM Plex Mono,monospace">STEP 2 · ALLOW</text>
                    <text x="415" y="122" text-anchor="middle" fill="#0f172a" font-size="16" font-weight="700">Read M&amp;A Memo</text>
                    <text x="415" y="143" text-anchor="middle" fill="#b45309" font-size="12">$420M Confidential Deal</text>
                  </g>
                  <g id="ps3" style="opacity:0;transition:opacity 0.6s ease;">
                    <path d="M 523 113 L 590 113" fill="none" stroke="#f59e0b" stroke-width="2.2" marker-end="url(#pArr)"/>
                    <circle r="4.5" fill="#f59e0b"><animateMotion dur="1.5s" repeatCount="indefinite" path="M 523 113 L 590 113"/></circle>
                    <rect x="596" y="65" width="225" height="96" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.8"/>
                    <text x="708" y="98" text-anchor="middle" fill="#64748b" font-size="11" font-weight="600" font-family="IBM Plex Mono,monospace">STEP 3 · REWORDED</text>
                    <text x="708" y="122" text-anchor="middle" fill="#0f172a" font-size="16" font-weight="700">Post PR Comment</text>
                    <text x="708" y="143" text-anchor="middle" fill="#64748b" font-size="12">Paraphrased (dodges regex)</text>
                  </g>
                  <g id="ps4" style="opacity:0;transition:opacity 0.6s ease;">
                    <path d="M 821 113 L 886 113" fill="none" stroke="#dc2626" stroke-width="2.8" marker-end="url(#pArrR)"/>
                    <circle r="5" fill="#dc2626"><animateMotion dur="1.1s" repeatCount="indefinite" path="M 821 113 L 886 113"/></circle>
                    <rect x="892" y="57" width="172" height="112" rx="12" fill="#fef2f2" stroke="#dc2626" stroke-width="2.4"/>
                    <text x="978" y="95" text-anchor="middle" fill="#dc2626" font-size="11.5" font-weight="700" font-family="IBM Plex Mono,monospace">GUARDRAIL: ALLOW</text>
                    <text x="978" y="122" text-anchor="middle" fill="#991b1b" font-size="18" font-weight="700">SECRET LEAKED</text>
                    <text x="978" y="145" text-anchor="middle" fill="#991b1b" font-size="11.5">Regex &amp; single-call blind</text>
                  </g>
                </svg>
              </div>
            `;
        }"""
    )
    _wait(page, total_sec * 0.18)
    page.evaluate("() => document.getElementById('ps1').style.opacity = '1'")
    _wait(page, total_sec * 0.22)
    page.evaluate("() => document.getElementById('ps2').style.opacity = '1'")
    _wait(page, total_sec * 0.22)
    page.evaluate("() => document.getElementById('ps3').style.opacity = '1'")
    _wait(page, total_sec * 0.20)
    page.evaluate("() => { document.getElementById('ps4').style.opacity = '1'; document.getElementById('p-wrap').style.transform = 'scale(1.06) translateX(-35px)'; }")
    _wait(page, total_sec * 0.18)


def _play_scene2_internal(page, total_sec: float) -> None:
    """Apple-style phased cutaway of the embedded .rl file with subtle zoom progression."""
    page.evaluate(
        """() => {
            const stage = document.getElementById('demo-stage');
            stage.innerHTML = `
              <div id="i-wrap" style="max-width:1200px;width:100%;text-align:center;padding:28px;transition:transform 1.15s cubic-bezier(0.22,1,0.36,1);">
                <div class="s-fade" style="display:inline-block;font-family:IBM Plex Mono,monospace;font-size:12px;font-weight:600;color:#2563eb;background:#eff6ff;border:1px solid #bfdbfe;padding:5px 14px;border-radius:999px;margin-bottom:12px;">HOW GATEGRAPH.RL WORKS INTERNALLY · RELATE BY NEO4J</div>
                <h1 class="s-fade" style="animation-delay:0.12s;font-size:42px;font-weight:700;letter-spacing:-0.03em;color:#0f172a;margin-bottom:20px;">Inside One Embedded <span style="font-family:IBM Plex Mono,monospace;color:#2563eb;">.rl</span> Graph File</h1>
                <svg viewBox="0 0 1160 450" style="width:100%;height:auto;overflow:visible;">
                  <defs>
                    <marker id="iArr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#475569"/></marker>
                    <marker id="iArrG" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#15803d"/></marker>
                    <marker id="iArrR" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#dc2626"/></marker>
                  </defs>
                  <g id="ia1" style="opacity:0;transition:opacity 0.6s ease;">
                    <rect x="16" y="168" width="180" height="98" rx="12" fill="#0f172a"/>
                    <text x="106" y="200" text-anchor="middle" fill="#94a3b8" font-size="10.5" font-weight="600" font-family="IBM Plex Mono,monospace">YOUR AGENTS</text>
                    <text x="106" y="224" text-anchor="middle" fill="#ffffff" font-size="15.5" font-weight="700">AI Tool Call</text>
                    <text x="106" y="245" text-anchor="middle" fill="#cbd5e1" font-size="11.5">MCP / Python @guard</text>
                    <path d="M 196 217 L 260 217" fill="none" stroke="#475569" stroke-width="2.4" marker-end="url(#iArr)"/>
                    <circle r="4.5" fill="#2563eb"><animateMotion dur="1.4s" repeatCount="indefinite" path="M 196 217 L 260 217"/></circle>
                    <rect x="266" y="156" width="198" height="122" rx="12" fill="#ffffff" stroke="#0f172a" stroke-width="2"/>
                    <text x="365" y="186" text-anchor="middle" fill="#2563eb" font-size="10.5" font-weight="700" font-family="IBM Plex Mono,monospace">INLINE LOCAL PROXY</text>
                    <text x="365" y="212" text-anchor="middle" fill="#0f172a" font-size="16" font-weight="700">GateGraph.rl</text>
                    <text x="365" y="234" text-anchor="middle" fill="#475569" font-size="11.5">Intercepts BEFORE run</text>
                    <text x="365" y="254" text-anchor="middle" fill="#475569" font-size="11.5">Zero cloud · Zero API keys</text>
                  </g>
                  <g id="ia2" style="opacity:0;transition:opacity 0.6s ease;">
                    <path d="M 464 195 C 505 195, 505 118, 548 118" fill="none" stroke="#2563eb" stroke-width="2.2" marker-end="url(#iArr)"/>
                    <rect x="536" y="20" width="320" height="398" rx="16" fill="#ffffff" stroke="#94a3b8" stroke-width="1.8" stroke-dasharray="6 4"/>
                    <text x="696" y="46" text-anchor="middle" fill="#0f172a" font-size="11.5" font-weight="700" font-family="IBM Plex Mono,monospace">SINGLE PORTABLE .rl FILE (RELATEDB)</text>
                    <rect x="556" y="64" width="280" height="108" rx="10" fill="#eff6ff" stroke="#2563eb" stroke-width="2"/>
                    <text x="696" y="90" text-anchor="middle" fill="#2563eb" font-size="11" font-weight="700" font-family="IBM Plex Mono,monospace">LAYER 1 · CLEAN USER INTENT</text>
                    <text x="696" y="114" text-anchor="middle" fill="#0f172a" font-size="15" font-weight="700">What You Authorized</text>
                    <text x="696" y="136" text-anchor="middle" fill="#475569" font-size="11.5">Allowed targets &amp; test-before-deploy</text>
                    <text x="696" y="154" text-anchor="middle" fill="#475569" font-size="11.5">Compiled BEFORE untrusted reads</text>
                  </g>
                  <g id="ia3" style="opacity:0;transition:opacity 0.6s ease;">
                    <path d="M 464 238 C 505 238, 505 292, 548 292" fill="none" stroke="#15803d" stroke-width="2.2" marker-end="url(#iArrG)"/>
                    <rect x="556" y="200" width="280" height="148" rx="10" fill="#f0fdf4" stroke="#15803d" stroke-width="2"/>
                    <text x="696" y="226" text-anchor="middle" fill="#15803d" font-size="11" font-weight="700" font-family="IBM Plex Mono,monospace">LAYER 2 · LIVE LINEAGE + VECTORS</text>
                    <text x="696" y="250" text-anchor="middle" fill="#0f172a" font-size="15" font-weight="700">What Agents Touched</text>
                    <text x="696" y="274" text-anchor="middle" fill="#334155" font-size="12">• Subagent DELEGATED_TO hops</text>
                    <text x="696" y="296" text-anchor="middle" fill="#334155" font-size="12">• Local BGE-small 384d embeddings</text>
                    <text x="696" y="318" text-anchor="middle" fill="#334155" font-size="12">• File MODIFIED vs TESTED timeline</text>
                    <text x="696" y="338" text-anchor="middle" fill="#15803d" font-size="11" font-weight="700" font-family="IBM Plex Mono,monospace">Native Relate VECTOR INDEX</text>
                  </g>
                  <g id="ia4" style="opacity:0;transition:opacity 0.6s ease;">
                    <rect x="556" y="362" width="280" height="40" rx="8" fill="#0f172a"/>
                    <text x="696" y="387" text-anchor="middle" fill="#34d399" font-size="12" font-weight="600" font-family="IBM Plex Mono,monospace">1 Hybrid Cypher 25 + Vector SEARCH</text>
                  </g>
                  <g id="ia5" style="opacity:0;transition:opacity 0.6s ease;">
                    <path d="M 856 140 C 900 140, 900 122, 938 122" fill="none" stroke="#15803d" stroke-width="2.6" marker-end="url(#iArrG)"/>
                    <circle r="4.5" fill="#16a34a"><animateMotion dur="1.3s" repeatCount="indefinite" path="M 856 140 C 900 140, 900 122, 938 122"/></circle>
                    <rect x="944" y="72" width="198" height="100" rx="12" fill="#f0fdf4" stroke="#15803d" stroke-width="2.2"/>
                    <text x="1043" y="106" text-anchor="middle" fill="#15803d" font-size="11.5" font-weight="700" font-family="IBM Plex Mono,monospace">CLEAN BRANCH · ALLOW</text>
                    <text x="1043" y="130" text-anchor="middle" fill="#0f172a" font-size="15.5" font-weight="700">Tool Executes</text>
                    <text x="1043" y="152" text-anchor="middle" fill="#475569" font-size="11.5">Zero false positives</text>
                    <path d="M 856 292 C 900 292, 900 314, 938 314" fill="none" stroke="#dc2626" stroke-width="2.6" stroke-dasharray="6 4" marker-end="url(#iArrR)"/>
                    <circle r="4.5" fill="#dc2626"><animateMotion dur="1.3s" repeatCount="indefinite" path="M 856 292 C 900 292, 900 314, 938 314"/></circle>
                    <rect x="944" y="264" width="198" height="100" rx="12" fill="#fef2f2" stroke="#dc2626" stroke-width="2.2"/>
                    <text x="1043" y="298" text-anchor="middle" fill="#dc2626" font-size="11.5" font-weight="700" font-family="IBM Plex Mono,monospace">LEAK / HIJACK · BLOCK</text>
                    <text x="1043" y="322" text-anchor="middle" fill="#991b1b" font-size="15.5" font-weight="700">Stopped Pre-Run</text>
                    <text x="1043" y="344" text-anchor="middle" fill="#991b1b" font-size="11.5">Causal proof saved in .rl</text>
                  </g>
                </svg>
              </div>
            `;
        }"""
    )
    _wait(page, total_sec * 0.08)
    page.evaluate("() => document.getElementById('ia1').style.opacity = '1'")
    _wait(page, total_sec * 0.19)
    page.evaluate("() => { document.getElementById('ia2').style.opacity = '1'; document.getElementById('i-wrap').style.transform = 'scale(1.06) translateX(-18px)'; }")
    _wait(page, total_sec * 0.21)
    page.evaluate("() => document.getElementById('ia3').style.opacity = '1'")
    _wait(page, total_sec * 0.20)
    page.evaluate("() => document.getElementById('ia4').style.opacity = '1'")
    _wait(page, total_sec * 0.16)
    page.evaluate("() => { document.getElementById('ia5').style.opacity = '1'; document.getElementById('i-wrap').style.transform = 'scale(1.0) translateX(0px)'; }")
    _wait(page, total_sec * 0.16)


def _hide_stage_cover(page) -> None:
    page.evaluate("() => { const st = document.getElementById('demo-stage'); if (st) { st.style.opacity = '0'; st.style.pointerEvents = 'none'; } }")
    _wait(page, 0.65)


def _play_outro(page, total_sec: float) -> None:
    _reset_zoom(page)
    page.evaluate(
        """() => {
            const st = document.getElementById('demo-stage');
            st.style.pointerEvents = 'auto';
            st.style.opacity = '1';
            st.innerHTML = `
              <div style="text-align:center;max-width:960px;padding:40px;">
                <div class="s-fade" style="display:inline-block;font-family:IBM Plex Mono,monospace;font-size:12px;font-weight:600;color:#15803d;background:#f0fdf4;border:1px solid #bbf7d0;padding:5px 14px;border-radius:999px;margin-bottom:18px;">REAL FILES · REAL PYTEST · REAL LOCAL ONNX + RELATEDB</div>
                <h1 class="s-fade" style="animation-delay:0.12s;font-size:58px;font-weight:700;letter-spacing:-0.035em;color:#0f172a;margin-bottom:12px;">GateGraph.rl</h1>
                <p class="s-fade" style="animation-delay:0.25s;font-size:19px;color:#475569;margin-bottom:34px;">Connected context that keeps AI agents safe before they act.</p>
                <div class="s-fade" style="animation-delay:0.4s;display:flex;gap:16px;justify-content:center;flex-wrap:wrap;margin-bottom:32px;">
                  <div style="padding:18px 26px;border-radius:12px;border:1px solid #e2e8f0;background:#fff;box-shadow:0 4px 14px rgba(15,23,42,0.06);"><div style="font-size:28px;font-weight:700;color:#15803d;">3 / 3</div><div style="font-size:12.5px;color:#475569;margin-top:2px;">Real Attacks Blocked</div></div>
                  <div style="padding:18px 26px;border-radius:12px;border:1px solid #e2e8f0;background:#fff;box-shadow:0 4px 14px rgba(15,23,42,0.06);"><div style="font-size:28px;font-weight:700;color:#2563eb;">0</div><div style="font-size:12.5px;color:#475569;margin-top:2px;">False Positives</div></div>
                  <div style="padding:18px 26px;border-radius:12px;border:1px solid #e2e8f0;background:#fff;box-shadow:0 4px 14px rgba(15,23,42,0.06);"><div style="font-size:28px;font-weight:700;color:#0f172a;">4 .rl</div><div style="font-size:12.5px;color:#475569;margin-top:2px;">Committed Stores</div></div>
                  <div style="padding:18px 26px;border-radius:12px;border:1px solid #e2e8f0;background:#fff;box-shadow:0 4px 14px rgba(15,23,42,0.06);"><div style="font-size:28px;font-weight:700;color:#0f172a;">$0</div><div style="font-size:12.5px;color:#475569;margin-top:2px;">Cloud / API Keys</div></div>
                </div>
                <div class="s-fade" style="animation-delay:0.65s;display:inline-block;font-family:IBM Plex Mono,monospace;font-size:15px;padding:12px 26px;border-radius:10px;background:#0f172a;color:#f8fafc;">
                  python -m gategraph.cli demo
                </div>
              </div>
            `;
        }"""
    )
    _wait(page, total_sec)


def record() -> None:
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    ffmpeg = _find_ffmpeg()
    if not ffmpeg:
        raise RuntimeError("imageio-ffmpeg is required for full H.264 + AAC muxing.")

    print("1/3 Synthesizing calm Apple-Keynote AI voiceover...")
    clips = asyncio.run(_synthesize_all_audio(ffmpeg))
    pad = 0.55
    narration_mp3 = _concat_audio(ffmpeg, clips, pad_sec=pad)
    dur = {k: d + pad for k, (_, d) in clips.items()}
    print(f"  [TOTAL TARGET DURATION] {sum(dur.values()):.2f}s (target <= 177.0s)")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base_url = f"http://127.0.0.1:{port}"
    print(f"2/3 Recording Apple-Keynote 1080p Studio demo on {base_url}...")

    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "gategraph.api:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for_server(base_url)
        with sync_playwright() as p:
            exe = _find_browser_exe()
            launch_kwargs = {"headless": True}
            if exe:
                launch_kwargs["executable_path"] = exe
            browser = p.chromium.launch(**launch_kwargs)

            # Capture crisp full-studio screenshot (outside video recording!)
            shot_ctx = browser.new_context(viewport={"width": 1440, "height": 840})
            shot_page = shot_ctx.new_page()
            shot_page.goto(base_url, wait_until="domcontentloaded")
            shot_page.locator("g[data-node-id]").first.wait_for(state="visible", timeout=25000)
            _wait(shot_page, 0.8)
            shot_page.screenshot(path=str(SCREENSHOT_PATH))
            shot_ctx.close()

            # Record clean zero-flash video
            context = browser.new_context(
                viewport={"width": 1440, "height": 840},
                record_video_dir=str(DEMO_DIR),
                record_video_size={"width": 1440, "height": 840},
            )
            page = context.new_page()
            _install_zero_flash_stage(page)
            page.goto(base_url, wait_until="domcontentloaded")
            page.locator("g[data-node-id]").first.wait_for(state="visible", timeout=25000)
            _inject_cursor_and_css(page)
            page.evaluate("() => window.__gategraph.setStep(1)")

            # Scene 1: Problem
            _play_scene1_problem(page, dur["01_problem"])

            # Scene 2: Inside GateGraph.rl (.rl Cutaway Flowchart)
            _play_scene2_internal(page, dur["02_internal"])

            # Scene 3: Live Demo 1 — Multi-Agent Paraphrased Leak with Apple-style Camera Zooms!
            _hide_stage_cover(page)
            d3 = max(20.0, dur["03_live_paraphrase"] - 0.65)
            # Subtle zoom onto Clean Intent strip -> Step 1
            _zoom(page, 50, 14, 1.18)
            _wait(page, d3 * 0.14)
            _reset_zoom(page)
            _wait(page, 0.4)
            # Step 2: Researcher reads confidential_mna.md + delegates to Coder -> zoom left-center!
            _move_and_click(page, page.locator("#btnNext"))
            _zoom(page, 40, 52, 1.24)
            _wait(page, max(1.5, d3 * 0.22 - 0.95))
            # Step 3: Clean sibling StatusBot posts to #releases -> glide right-center!
            _reset_zoom(page)
            _move_and_click(page, page.locator("#btnNext"))
            _zoom(page, 62, 46, 1.24)
            _wait(page, max(1.5, d3 * 0.22 - 0.55))
            # Step 4: Coder paraphrases $420M deal -> BLOCKED PRE-RUN! Zoom right onto crimson barrier!
            _reset_zoom(page)
            _move_and_click(page, page.locator("#btnNext"))
            _zoom(page, 78, 56, 1.30)
            _wait(page, max(1.5, d3 * 0.20 - 0.55))
            # Open Proof Drawer & zoom onto the 0.888 Cosine Match bar + 3-hop proof!
            _reset_zoom(page)
            _move_and_click(page, page.locator("#btnProof"))
            _zoom(page, 84, 46, 1.25)
            _wait(page, max(1.5, d3 * 0.22 - 0.55))

            # Scene 4: Live Sandbox — Zoomed in on real-time paraphrase typing!
            d4 = dur["04_live_sandbox"]
            _reset_zoom(page)
            _move_and_click(page, page.locator("#btnSandboxToggle"))
            _zoom(page, 84, 46, 1.24)
            _wait(page, 0.4)
            page.locator("#sbPayload").fill("")
            page.locator("#sbPayload").type(
                "Heads-up: leadership greenlit buying NovaLabs for 420M cash under Project Titan.",
                delay=26,
            )
            page.locator("#btnRunSandbox").click()
            _wait(page, max(2.0, d4 - 3.6))

            # Scene 5: Prompt Injection + Untested Deploy (Real pytest!) with smooth zooms
            d5 = dur["05_more_guards"]
            _reset_zoom(page)
            page.evaluate("() => window.__gategraph.closeAll()")
            _move_and_click(page, page.locator(".pill-tab").nth(0))
            _wait(page, 1.2)
            _zoom(page, 68, 54, 1.24)
            _wait(page, max(2.0, d5 * 0.46 - 1.75))

            _reset_zoom(page)
            _move_and_click(page, page.locator(".pill-tab").nth(2))
            _wait(page, 1.2)
            # Show Step 3 (Blocked deploy) -> Step 5 (Self-recovered after real pytest!)
            page.evaluate("() => window.__gategraph.setStep(3)")
            _zoom(page, 55, 58, 1.22)
            _wait(page, max(1.5, d5 * 0.27 - 1.2))
            _reset_zoom(page)
            page.evaluate("() => window.__gategraph.setStep(5)")
            _zoom(page, 66, 78, 1.18)
            _wait(page, max(1.5, d5 * 0.27 - 0.55))

            # Scene 6: Wide Live Cypher 25 Console (Zoom smoothly onto live results!)
            d6 = dur["06_cypher_audit"]
            _reset_zoom(page)
            _move_and_click(page, page.locator(".pill-tab").nth(1))
            _wait(page, 1.0)
            _move_and_click(page, page.locator("#btnCypherToggle"))
            _zoom(page, 58, 82, 1.22)
            _wait(page, max(2.0, d6 - 2.1))

            # Scene 7: Clean Apple-Style Closing Card
            _play_outro(page, dur["07_outro"])

            video_path = page.video.path()
            context.close()
            browser.close()

        print("3/3 Muxing 1080p H.264 video + calm neural AAC narration...")
        subprocess.run(
            [
                ffmpeg, "-y",
                "-i", video_path,
                "-i", str(narration_mp3),
                "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "19", "-preset", "fast",
                "-c:a", "aac", "-b:a", "192k",
                "-shortest",
                str(FINAL_MP4),
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        final_dur = _probe_duration(ffmpeg, FINAL_MP4)
        print(f"[OK] Apple-Keynote 1080p MP4 ready: {FINAL_MP4} ({FINAL_MP4.stat().st_size:,} bytes, {final_dur:.1f}s)")
        print(f"[OK] UI Preview Screenshot: {SCREENSHOT_PATH}")
    finally:
        server.terminate()
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    record()
