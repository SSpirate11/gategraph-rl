"""Generate frame-locked SRT + Apple-style ASS subtitles from exact per-scene MP4 durations and burn into MP4."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import imageio_ffmpeg

from scripts.record_demo import AUDIO_DIR, CLIPS_DIR, DEMO_DIR, FINAL_MP4, SCENES


DISPLAY_TEXT: dict[str, str] = {
    "01_hook": (
        "In 2025, AI agents leaked private data and wiped production systems because a document told them to. "
        "Every individual tool call looked normal. The real danger was in how those calls connected. "
        "GateGraph.rl checks those connections before any tool call runs."
    ),
    "02_one_file": (
        "It runs as a single Relate database file per session, embedded right inside the proxy. "
        "No external server, no Docker containers, and no API keys required."
    ),
    "03_paraphrase_branches": (
        "Watch two branches run on real local files. "
        "Researcher reads a confidential acquisition memo and delegates context to Coder. "
        "Meanwhile, an independent StatusBot posts routine build health to Slack, and Relate allows it immediately. "
        "When Coder rewords the secret in completely new language to dodge regex filters, "
        "GateGraph traces the handoff through the Relate graph and blocks it before execution using a real neural model running locally."
    ),
    "04_url_leak": (
        "Leaks don't only leave through send tools. "
        "Here, an agent hides the secret inside a web fetch query string. "
        "Most guards treat fetches as harmless reads, but GateGraph inspects URL parameters and blocks it before the request ever leaves."
    ),
    "05_deploy_gate": (
        "Not every agent failure is a data leak. "
        "Here, an agent edits auth.py, tests only billing.py, and tries to ship. "
        "The Relate graph hashes the actual file on disk, sees auth.py changed after its last passing test, and holds the deploy. "
        "Once auth.py passes tests, the deploy goes through."
    ),
    "06_claude_code_hook": (
        "It also drops straight into Claude Code as a PreToolUse hook. "
        "Safe workspace calls pass through untouched so Claude's own prompts still work, "
        "while workspace escapes, wipers, and untested Bash deploys are denied before execution."
    ),
    "07_single_use_approval": (
        "Humans can step in to approve a blocked action, but every approval is bound to one exact payload hash, once. "
        "Replaying the token or modifying a single character returns 403."
    ),
    "08_cypher_audit": (
        "Every decision, edge, and proof artifact lives inside one Relate file you can query with Cypher — "
        "an audit trail you can commit straight to Git."
    ),
    "09_redteam_and_outro": (
        "We red-teamed it in public — all 51 tests, real incident replays, and known limits are right in the repo. "
        "Clone GateGraph.rl and run it in ten seconds."
    ),
}


def _probe_duration(ff: str, p: Path) -> float:
    res = subprocess.run([ff, "-i", str(p)], capture_output=True, text=True)
    m = re.search(r"Duration:\s*(\d+):(\d+):(\d+\.\d+)", res.stderr)
    if not m:
        return 8.0
    return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))


def _chunk_text(text: str, max_chars: int = 72) -> list[str]:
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
    cursor = 0.0

    for key, _ in SCENES:
        clip_mp4 = CLIPS_DIR / f"{key}.mp4"
        mp3 = AUDIO_DIR / f"{key}.mp3"
        clip_dur = _probe_duration(ff, clip_mp4)
        speech_dur = min(_probe_duration(ff, mp3), clip_dur)
        chunks = _chunk_text(DISPLAY_TEXT[key], max_chars=74)
        weights = [max(len(c), 12) for c in chunks]
        total_w = sum(weights)

        t = cursor
        for chunk, w in zip(chunks, weights):
            c_dur = speech_dur * (w / total_w)
            entries.append((t, t + c_dur, chunk))
            t += c_dur
        cursor += clip_dur

    srt_path = DEMO_DIR / "gategraph_demo.srt"
    srt_lines = [
        f"{idx}\n{_fmt_srt(s)} --> {_fmt_srt(e)}\n{txt}\n"
        for idx, (s, e, txt) in enumerate(entries, start=1)
    ]
    srt_path.write_text("\n".join(srt_lines), encoding="utf-8")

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

    out_tmp = DEMO_DIR / "gategraph_demo_sub.mp4"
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
    final_dur = _probe_duration(ff, FINAL_MP4)
    print(f"[OK] Generated {len(entries)} frame-locked subtitles -> {srt_path}")
    print(f"[OK] Burned subtitles into {FINAL_MP4} ({FINAL_MP4.stat().st_size:,} bytes, {final_dur:.2f}s)")


if __name__ == "__main__":
    main()
