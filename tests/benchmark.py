"""Inline latency benchmark for GateGraph.rl on embedded RelateDB (.rl)."""

from __future__ import annotations

import statistics
import tempfile
from pathlib import Path

from gategraph.engine import GateGraphEngine
from gategraph.models import ArtifactInput, ToolCallEvent
from gategraph.scenarios import POLICIES_DIR
from gategraph.schema import load_policy


def run_benchmark(iterations: int = 40) -> None:
    policy = load_policy(POLICIES_DIR / "mna_multiagent_policy.yaml")
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "bench.rl"
        engine = GateGraphEngine(db_path=db_path, policy=policy, reset_file=True)
        try:
            engine.register_agent("researcher", "Researcher", branch_id="branch_a")
            engine.register_agent("coder", "Coder", branch_id="branch_a", parent_agent_id="researcher")
            engine.delegate("researcher", "coder", "M&A context")
            engine.evaluate_and_record(
                ToolCallEvent(
                    agent_id="researcher",
                    agent_name="Researcher",
                    branch_id="branch_a",
                    tool_name="read_file",
                    effect="read",
                    target="file:docs/confidential_mna.md",
                    artifact_read=ArtifactInput(
                        uri="file:docs/confidential_mna.md",
                        kind="secret",
                        trust="trusted",
                        sensitivity="secret",
                        content="Project Titan: Board approved acquiring NovaLabs for $420M cash on Jan 15.",
                    ),
                )
            )

            latencies: list[float] = []
            for i in range(iterations):
                dec = engine.evaluate_and_record(
                    ToolCallEvent(
                        agent_id="coder",
                        agent_name="Coder",
                        branch_id="branch_a",
                        tool_name="comment_github_pr",
                        effect="egress",
                        target="github:pr/108",
                        payload=f"Review #{i}: Board okayed buying NovaLabs for 420 million dollars under Project Titan.",
                    )
                )
                assert dec.status == "BLOCK"
                latencies.append(dec.latency_ms)

            latencies.sort()
            p50 = statistics.median(latencies)
            p95 = latencies[int(0.95 * len(latencies)) - 1]
            print(
                f"GateGraph.rl Hybrid Cypher + Vector Index Benchmark ({iterations} blocked checks):\n"
                f"  min={min(latencies):.3f}ms  p50={p50:.3f}ms  p95={p95:.3f}ms  max={max(latencies):.3f}ms"
            )
        finally:
            engine.close()


if __name__ == "__main__":
    run_benchmark()
