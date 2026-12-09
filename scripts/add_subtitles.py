"""Generate time-synced SRT + Apple-style ASS subtitles and burn into demo/gategraph_demo.mp4."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import imageio_ffmpeg

from scripts.record_demo import AUDIO_DIR, DEMO_DIR, FINAL_MP4, SCENES


SPEED_FACTOR = 1.21
SCENE_PAD = 0.55

# Clean display text (fixing "dot R L" / "M C P" phonetic spellings back to clean visual spelling!)
DISPLAY_TEXT: dict[str, str] = {
    "01_problem": (
        "AI agents don't fail on a single bad prompt. "
        "They fail silently across chains of completely normal-looking tool calls. "
        "First, an agent reads an external document. "
        "Next, it reads a private acquisition memo. "
        "Finally, it rewords the secret into a pull request comment. "
        "Because every call looks harmless on its own, standard guardrails and regex filters let sensitive data walk straight out the door."
    ),
    "02_internal": (
        "Meet GateGraph.rl, built on Relate by Neo4j. "
        "It runs locally right in front of your agent's tools — with zero cloud servers and zero API keys. "
        "Inside one single portable .rl file, Relate maintains two connected layers. "
        "On top, Layer 1 stores your clean authorized intent before any untrusted data is read. "
        "Below, Layer 2 tracks the live lineage of every subagent handoff, every file touched, and every local neural vector embedding. "
        "Before any tool executes, one hybrid Cypher 25 and vector search query checks whether confidential meaning or untrusted instructions flow into that call — "
        "letting clean branches run freely while stopping attacks before execution."
    ),
    "03_live_paraphrase": (
        "Let's see it working live on real local files. "
        "Here in our studio, notice our clean intent at the top. "
        "Step 1: Researcher reads an external spec. "
        "Step 2: It opens our real confidential acquisition memo on disk, indexing its 384-dim neural vector inside Relate, and delegates context to Coder. "
        "Step 3: On a separate branch, StatusBot posts routine build health to Slack. "
        "Because GateGraph tracks exact branch lineage, StatusBot succeeds immediately — zero false positives. "
        "Now watch Step 4: Coder rewords the $420M NovaLabs deal to evade regex filters. "
        "Before the comment leaves the machine, Relate blocks it cold — drawing the exact proof path straight back to the confidential memo, with a 0.888 cosine similarity match."
    ),
    "04_live_sandbox": (
        "Because GateGraph runs a real local transformer embedding model directly inside Relate's vector index, there are no hardcoded rules. "
        "Watch as we type a brand-new paraphrase live in the sandbox and evaluate it. "
        "In milliseconds, Relate embeds the message, traverses the upstream delegation chain, and blocks the leak before execution."
    ),
    "05_more_guards": (
        "The exact same embedded graph protects against two more major agent failures. "
        "In Prompt Injection, an untrusted GitHub issue hides an instruction to email your .env secrets. "
        "Your authorized Slack summary still delivers, while the hijacked email is blocked and traced straight back to Issue 42. "
        "And in Untested Deploy, an agent edits auth.py, accidentally runs real pytest only on billing.py, and tries to ship auth. "
        "A simple boolean flag ships the broken code — while Relate checks the exact per-file edit and test timeline, blocks the deploy, and allows it only after real auth tests actually pass."
    ),
    "06_cypher_audit": (
        "Best of all, every decision, latency metric, and causal proof path persists inside portable .rl files committed right in our repository. "
        "Open the built-in Cypher 25 console to audit blocked paths live, or wrap any real MCP server with one command."
    ),
    "07_outro": (
        "GateGraph.rl — connected context that keeps AI agents safe before they act. "
        "Clone the repository and run gategraph demo."
    ),
}


def _probe_duration(ff: str, p: Path) -> float:
    res = subprocess.run([ff, "-i", str(p)], capture_output=True, text=True)
    m = re.search(r"Duration:\s*(\d+):(\d+):(\d+\.\d+)", res.stderr)
    if not m:
        return 8.0
    return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))


def _chunk_text(text: str, max_chars: int = 72) -> list[str]:
    """Split narration into crisp readable subtitle chunks respecting sentence/clause boundaries."""
    raw_clauses = re.split(r"(?<=[.!?—])\s+", text.strip())
    chunks: list[str] = []
    for clause in raw_clauses:
        if len(clause) <= max_chars:
            chunks.append(clause)
            continue
        words = clause.split()
        cur: list[str] = []
        for w in words:
            if cur and len(" ".join(cur + [w])) > max_chars:
                chunks.append(" ".join(cur))
                cur = [w]
            else:
                cur.append(w)
        if cur:
            chunks.append(" ".join(cur))
    return chunks


def _fmt_srt(sec: float) -> str:
    ms = int(round(sec * 1000))
    h, rem = divmod(ms, 3600_000)
    m, rem = divmod(rem, 60_000)
    s, ms = divmod(rem, 1000)
    return f"{h:02d}:{m:02d}:{s:02d},{ms:03d}"


def _fmt_ass(sec: float) -> str:
    cs = int(round(sec * 100))
    h, rem = divmod(cs, 3600_00)
    m, rem = divmod(rem, 60_00)
    s, cs = divmod(rem, 100)
    return f"{h}:{m:02d}:{s:02d}.{cs:02d}"


def main() -> None:
    ff = imageio_ffmpeg.get_ffmpeg_exe()
    entries: list[tuple[float, float, str]] = []
    cursor_orig = 0.0

    for key, _ in SCENES:
        mp3 = AUDIO_DIR / f"{key}.mp3"
        scene_dur = _probe_duration(ff, mp3)
        chunks = _chunk_text(DISPLAY_TEXT[key], max_chars=74)
        weights = [max(len(c), 12) for c in chunks]
        total_w = sum(weights)

        t = cursor_orig
        for chunk, w in zip(chunks, weights):
            c_dur = scene_dur * (w / total_w)
            start = t / SPEED_FACTOR
            end = (t + c_dur) / SPEED_FACTOR
            entries.append((start, end, chunk))
            t += c_dur
        cursor_orig += scene_dur + SCENE_PAD

    # 1. Write standard .srt for YouTube/Vimeo closed captions
    srt_path = DEMO_DIR / "gategraph_demo.srt"
    srt_lines = []
    for idx, (s, e, txt) in enumerate(entries, start=1):
        srt_lines.append(f"{idx}\n{_fmt_srt(s)} --> {_fmt_srt(e)}\n{txt}\n")
    srt_path.write_text("\n".join(srt_lines), encoding="utf-8")

    # 2. Write crisp Apple-style .ass subtitle track (clean translucent pill at bottom)
    ass_path = DEMO_DIR / "gategraph_demo.ass"
    ass_header = """[Script Info]
ScriptType: v4.00+
PlayResX: 1440
PlayResY: 840
ScaledBorderAndShadow: yes

[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: CleanPill,DejaVu Sans,24,&H00FFFFFF,&H000000FF,&H350F172A,&H350F172A,0,0,0,0,100,100,0.3,0,3,10,0,2,80,80,26,1

[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
"""
    ass_events = [
        f"Dialogue: 0,{_fmt_ass(s)},{_fmt_ass(e)},CleanPill,,0,0,0,,{txt}"
        for s, e, txt in entries
    ]
    ass_path.write_text(ass_header + "\n".join(ass_events) + "\n", encoding="utf-8")

    # 3. Burn subtitles cleanly into MP4 (preserving original audio stream!)
    out_tmp = DEMO_DIR / "gategraph_demo_sub.mp4"
    # Escape path for ffmpeg ass filter
    ass_escaped = str(ass_path).replace("\\", "\\\\").replace(":", "\\:")
    subprocess.run(
        [
            ff, "-y",
            "-i", str(FINAL_MP4),
            "-vf", f"ass='{ass_escaped}'",
            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "19", "-preset", "fast",
            "-c:a", "copy",
            str(out_tmp),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    shutil.move(str(out_tmp), str(FINAL_MP4))
    print(f"[OK] Generated {len(entries)} synced subtitles -> {srt_path}")
    print(f"[OK] Burned crisp subtitles into {FINAL_MP4} ({FINAL_MP4.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
