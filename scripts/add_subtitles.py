"""Generate time-synced SRT + Apple-style ASS subtitles and burn into demo/gategraph_demo.mp4."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import imageio_ffmpeg

from scripts.record_demo import AUDIO_DIR, DEMO_DIR, FINAL_MP4, SCENE_PAD, SCENES


SPEED_FACTOR = 1.00

DISPLAY_TEXT: dict[str, str] = {
    "01_hook": (
        "In 2025, agents leaked private data because a document told them to. "
        "Each tool call looked normal. The danger was in how they connected. "
        "GateGraph.rl checks those connections before any call runs."
    ),
    "02_one_file": (
        "It's one Relate file per session, running inside the proxy. "
        "No server, no Docker, no API keys."
    ),
    "03_paraphrase_branches": (
        "The Coder never read the memo; it was handed the context. "
        "It rewrote the secret in new words. "
        "GateGraph.rl follows the handoff through the Relate graph and matches meaning with a real neural model running locally. "
        "The unrelated status bot isn't touched."
    ),
    "04_url_leak": (
        "Leaks don't only go out through send. "
        "This one hides in a web fetch's query string. "
        "Most guards treat fetches as harmless reads, but GateGraph catches it before the request leaves."
    ),
    "05_deploy_gate": (
        "Not every failure is a leak. "
        "The Relate graph knows auth.py changed after its last passing test, so the deploy waits. "
        "Test the actual file on disk, and it goes through."
    ),
    "06_single_use_approval": (
        "Humans can approve a blocked action, but an approval covers one exact payload, once. "
        "Replaying the token or changing the payload returns 403."
    ),
    "07_cypher_audit": (
        "Every decision is stored as a path inside one Relate file you can query with Cypher. "
        "It's an audit trail you can commit straight to Git."
    ),
    "08_redteam_honest": (
        "We red-teamed it ourselves. "
        "The bypass tests, real incident replays, and known limits are all right in the repo."
    ),
    "09_outro": "Clone it and it runs in ten seconds.",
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

    srt_path = DEMO_DIR / "gategraph_demo.srt"
    srt_lines = []
    for idx, (s, e, txt) in enumerate(entries, start=1):
        srt_lines.append(f"{idx}\n{_fmt_srt(s)} --> {_fmt_srt(e)}\n{txt}\n")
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
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.move(str(out_tmp), str(FINAL_MP4))
    final_dur = _probe_duration(ff, FINAL_MP4)
    print(f"[OK] Generated {len(entries)} synced subtitles -> {srt_path}")
    print(f"[OK] Burned crisp subtitles into {FINAL_MP4} ({FINAL_MP4.stat().st_size:,} bytes, {final_dur:.2f}s)")


if __name__ == "__main__":
    main()
