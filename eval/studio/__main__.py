"""Command line of the local model testing studio. Run from the repository root.

    python -m eval.studio demo [--workers N]
    python -m eval.studio seal --suite SUITE.json --model ID --claim TEXT --attempts N --k K --threshold 4/5 --out FILE
    python -m eval.studio verify FILE [--seal SHA256]
    python -m eval.studio run --proposition FILE --suite SUITE.json --endpoint http://127.0.0.1:PORT/v1

``demo`` tests the scripted stub server, not a model. Each command prints one line of canonical JSON.
Exit status: 0 supported, sealed or verified; 1 not supported or refused; 2 usage; 3 undecided.
"""
from __future__ import annotations

import argparse
import re
import sys
from fractions import Fraction

from eval.competition.receipt import canonical_json
from eval.studio import local_kernel as kernel
from eval.studio.grader_bridge import GraderError, GraderSpec
from eval.studio.propositions import (METRICS, NOT_SUPPORTED, SUPPORTED, UNDECIDED, PropositionError,
                                      SystemProposition, read_regular_file, write_bytes_once)

EXIT_OK, EXIT_REFUSED, EXIT_USAGE, EXIT_UNDECIDED = 0, 1, 2, 3
_EXIT = {SUPPORTED: EXIT_OK, NOT_SUPPORTED: EXIT_REFUSED, UNDECIDED: EXIT_UNDECIDED}

DEMO_TASKS = (
    kernel.StudioTask("arithmetic", "What is 6 times 7? Reply with the number.", GraderSpec("exact", "42")),
    kernel.StudioTask("flaky", "Name the capital of France.", GraderSpec("contains", "Paris")),
    kernel.StudioTask("structured", "Reply with a JSON object: ok is true.", GraderSpec("json_equals", '{"ok": true}')),
)


def demo_reply(request: dict) -> kernel.ScriptedReply:
    """A fixed answer for each prompt and seed: reasoning that must not be graded, and one miss in five."""
    prompt, seed = request["messages"][0]["content"], request["seed"]
    if "6 times 7" in prompt:
        return kernel.ScriptedReply("<think>6 * 7 is 41? No.</think>\n42\n")
    if "France" in prompt:
        return kernel.ScriptedReply("<think>Paris</think>Lyon" if seed % 5 == 4 else "It is Paris.")
    return kernel.ScriptedReply('{"ok":true}', reasoning="The object needs one key.")


def _threshold(text: str) -> Fraction:
    if re.fullmatch(r"[0-9]{1,9}(/[1-9][0-9]{0,8})?", text) is None:
        raise argparse.ArgumentTypeError("write the threshold as an exact fraction such as 4/5")
    return Fraction(text)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m eval.studio", allow_abbrev=False,
                                     description="Test a local model against a sealed proposition.")
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="run the built-in suite against the scripted stub server")
    seal = commands.add_parser("seal", help="seal a proposition about a suite and write it once")
    seal.add_argument("--suite", required=True)
    seal.add_argument("--model", required=True)
    seal.add_argument("--claim", required=True)
    seal.add_argument("--id", default="proposition")
    seal.add_argument("--attempts", type=int, required=True)
    seal.add_argument("--k", type=int, required=True)
    seal.add_argument("--threshold", type=_threshold, required=True)
    seal.add_argument("--metric", choices=METRICS, default="pass_hat_k")
    seal.add_argument("--out", required=True)
    verify = commands.add_parser("verify", help="check a stored proposition against its seal")
    verify.add_argument("proposition")
    verify.add_argument("--seal", help="the seal recorded when the proposition was written")
    run = commands.add_parser("run", help="run a sealed proposition against a loopback endpoint")
    run.add_argument("--proposition", required=True)
    run.add_argument("--seal", help="the seal recorded when the proposition was written")
    run.add_argument("--suite", required=True)
    run.add_argument("--endpoint", required=True, help="such as http://127.0.0.1:8000/v1")
    run.add_argument("--runtime", choices=("sglang", "vllm", "vllm-metal"), help="also check this serving runtime")
    run.add_argument("--runtime-version", default="")
    run.add_argument("--timeout", type=float, default=60.0, help="seconds per attempt (default 60)")
    for command in (demo, run):
        command.add_argument("--workers", type=int, default=1, help=f"1 to {kernel.MAX_WORKERS} (default 1)")
        command.add_argument("--out", help="also write the report here; an existing file is never replaced")
    return parser


def _command(args: argparse.Namespace) -> tuple[int, bytes]:
    if args.command == "verify":
        proposition = SystemProposition.load(args.proposition, expected_seal=args.seal)
        return EXIT_OK, proposition.to_bytes()
    if args.command == "seal":
        proposition = kernel.propose(
            kernel.load_suite(read_regular_file(args.suite)), proposition_id=args.id, claim=args.claim,
            model_id=args.model, attempts=args.attempts, k=args.k, threshold=args.threshold, metric=args.metric)
        proposition.write_once(args.out)
        return EXIT_OK, proposition.to_bytes()
    if args.command == "demo":
        proposition = kernel.propose(
            DEMO_TASKS, proposition_id="demo", claim="The scripted stub passes its own suite.",
            model_id="scripted-stub", attempts=5, k=3, threshold=Fraction(4, 5))
        with kernel.StubModelServer(demo_reply) as server:
            report = kernel.run_suite(proposition, DEMO_TASKS, server.base_url, workers=args.workers)
    else:
        if not 0 < args.timeout <= 86_400:
            raise kernel.KernelError(kernel.E_STUDIO_SUITE, "timeout must be from 0 to 86400 seconds")
        report = kernel.run_suite(
            SystemProposition.load(args.proposition, expected_seal=args.seal),
            kernel.load_suite(read_regular_file(args.suite)), args.endpoint, workers=args.workers,
            timeout_s=args.timeout, runtime=args.runtime, runtime_version=args.runtime_version)
    payload = canonical_json(report) + b"\n"
    if args.out:
        write_bytes_once(args.out, payload)
    return _EXIT[report["score"]["verdict"]], payload


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        status, payload = _command(args)
    except (PropositionError, GraderError, kernel.KernelError) as exc:
        status, payload = EXIT_REFUSED, canonical_json({"code": exc.code, "detail": exc.detail}) + b"\n"
    except OSError as exc:
        status, payload = EXIT_REFUSED, canonical_json({"code": "E_STUDIO_FILE", "detail": str(exc)}) + b"\n"
    sys.stdout.write(payload.decode("ascii"))
    return status


if __name__ == "__main__":
    sys.exit(main())
