"""Generate time-synced SRT + Apple-style ASS subtitles and burn into demo/gategraph_demo.mp4."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import imageio_ffmpeg

from scripts.record_demo import AUDIO_DIR, DEMO_DIR, FINAL_MP4, SCENE_PAD, SCENES


SPEED_FACTOR = 1.08

# Clean visual text (fixing spoken phonetics like "dot R L" / "B G E" back to crisp visual spelling)
DISPLAY_TEXT: dict[str, str] = {
    "01_problem": (
        "AI agents don't fail on a single bad prompt. "
        "They fail across chains of normal-looking tool calls — "
        "reading an external document, touching a private acquisition memo, "
        "then paraphrasing the secret out in a pull request."
    ),
    "02_internal": (
        "Meet GateGraph.rl, an embedded authorization and provenance firewall built on Relate by Neo4j. "
        "Inside one portable .rl file, Layer 1 records your clean authorized intent, "
        "while Layer 2 tracks every agent handoff, file touched, and 384-dim local neural vector. "
        "Before any tool executes, one hybrid Cypher and vector query decides whether it's safe."
    ),
    "03_live_branches": (
        "Let's watch two agent branches live on real local files. "
        "Orchestrator spawns Researcher, which reads our confidential acquisition memo on disk and delegates context to Coder. "
        "Independently, Orchestrator spawns StatusBot as a clean sibling. "
        "When StatusBot posts build health to Slack, Relate verifies its clean branch and allows it immediately. "
        "When Coder rewords the $420M NovaLabs deal to evade regex filters, "
        "Relate blocks it before execution — scoring 0.888 cosine similarity."
    ),
    "04_inspect_proof": (
        "Click the blocked Coder node to inspect the proof. "
        "GateGraph displays the cosine similarity, normalized Relate score, threshold, "
        "exact confidential file accessed by Researcher, how context flowed to Coder, "
        "and the exact Cypher traversal that intercepted it with zero bytes leaked."
    ),
    "05_live_sandbox": (
        "Open Live Sandbox to test any brand-new paraphrase. "
        "As we type an unseen wording and hit evaluate, our local BGE-small ONNX model embeds it "
        "into Relate's vector index and blocks it in milliseconds — zero hardcoded rules."
    ),
    "06_cypher_audit": (
        "Finally, open the live Cypher 25 console against our persistent .rl store. "
        "One traversal explains both branches side by side — why clean StatusBot was allowed, "
        "and why delegated Coder was blocked. "
        "The same embedded graph also blocks unauthorized reads, prompt injections, and untested deploys."
    ),
    "07_outro": (
        "Across 100 adversarial ONNX cases, GateGraph achieved 100% recall and 0% false positives. "
        "Try it live or run gategraph demo."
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

    # 2. Write crisp Apple-style .ass subtitle track (clean translucent pill at very bottom edge)
    ass_path = DEMO_DIR / "gategraph_demo.ass"
    ass_header = """[Script Info]
ScriptType: v4.00+
PlayResX: 1440
PlayResY: 840
ScaledBorderAndShadow: yes

[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: CleanPill,DejaVu Sans,22,&H00FFFFFF,&H000000FF,&H300F172A,&H300F172A,0,0,0,0,100,100,0.2,0,3,9,0,2,80,80,14,1

[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
"""
    ass_events = [
        f"Dialogue: 0,{_fmt_ass(s)},{_fmt_ass(e)},CleanPill,,0,0,0,,{txt}"
        for s, e, txt in entries
    ]
    ass_path.write_text(ass_header + "\n".join(ass_events) + "\n", encoding="utf-8")

    # 3. Apply subtle tempo adjustment (keeps strictly <= 120s) + burn crisp subtitles into MP4
    out_tmp = DEMO_DIR / "gategraph_demo_sub.mp4"
    ass_escaped = str(ass_path).replace("\\", "\\\\").replace(":", "\\:")
    vf_chain = f"setpts=PTS/{SPEED_FACTOR:.4f},ass='{ass_escaped}'" if abs(SPEED_FACTOR - 1.0) > 1e-3 else f"ass='{ass_escaped}'"
    cmd = [
        ff, "-y",
        "-i", str(FINAL_MP4),
        "-vf", vf_chain,
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "19", "-preset", "fast",
    ]
    if abs(SPEED_FACTOR - 1.0) > 1e-3:
        cmd += ["-af", f"atempo={SPEED_FACTOR:.4f}", "-c:a", "aac", "-b:a", "192k"]
    else:
        cmd += ["-c:a", "copy"]
    cmd.append(str(out_tmp))
    subprocess.run(
        cmd,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    shutil.move(str(out_tmp), str(FINAL_MP4))
    final_dur = _probe_duration(ff, FINAL_MP4)
    print(f"[OK] Generated {len(entries)} synced subtitles -> {srt_path}")
    print(f"[OK] Burned crisp subtitles into {FINAL_MP4} ({FINAL_MP4.stat().st_size:,} bytes, {final_dur:.2f}s)")


if __name__ == "__main__":
    main()
