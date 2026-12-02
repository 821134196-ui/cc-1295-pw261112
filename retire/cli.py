"""Command-line interface for dir-retire.

Subcommands:
  scenario   materialize a built-in demonstration scenario (real disk file)
  plan       build a readable retirement plan (plan.json + plan.md)
  validate   re-check a plan against current inputs/disk
  execute    run a plan (pointwise receipts or whole-disk certificate)
  verify     independently verify receipts/certificate against the disk
  demo       run the full fault-injection / invalidation demonstration
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import TOOL_NAME, __version__
from .credentials import load_signing_key
from .disk import make_layer
from .execute import execute_plan, verify_credentials
from .model import read_json, write_json
from .plan import build_plan, save_plan, validate_plan
from .scenario import build_scenario


def _print_json(obj: object) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=False))


def _cmd_scenario(args: argparse.Namespace) -> int:
    info = build_scenario(args.dir, kind=args.kind)
    print(f"[scenario] {args.kind} scenario written to {info['dir']}")
    print(f"  inputs : {info['inputs']}")
    print(f"  disk   : {info['disk']} ({Path(info['disk']).stat().st_size} bytes)")
    print(f"  layout : {info['layout']}")
    return 0


def _cmd_plan(args: argparse.Namespace) -> int:
    plan = build_plan(
        args.inputs, strategy=args.strategy, wipe_fill=args.fill_byte
    )
    if args.plan:
        plan_path = Path(args.plan)
    else:
        stem = "plan-whole" if args.strategy == "whole-disk" else "plan"
        plan_path = Path(args.inputs).resolve().parent / f"{stem}.json"
    save_plan(plan, plan_path)
    print(f"[plan] {plan['plan_id']} strategy={plan['strategy']}")
    print(f"  JSON: {plan_path}")
    print(f"  Markdown readable plan: {plan_path.with_suffix('.md')}")
    rs = plan["reference_summary"]
    print(
        f"  blocks: {rs['total_blocks']} total, {rs['eligible_blocks']} "
        f"eligible, {rs['pinned_blocks']} protected; "
        f"intervals={len(plan['intervals'])}"
    )
    if plan["strategy"] == "whole-disk":
        wd = plan["whole_disk"]
        print(f"  whole-disk admissible: {wd['admissible']} "
              f"(pinned={wd['pinned_block_count']})")
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    plan = read_json(args.plan)
    report = validate_plan(plan, inputs_path=args.inputs)
    _print_json(report)
    return 0 if report["valid"] else 3


def _cmd_execute(args: argparse.Namespace) -> int:
    plan = read_json(args.plan)
    layer = make_layer(args.fault)
    key = load_signing_key(args.sign_key)
    artifacts = Path(args.artifacts_dir) if args.artifacts_dir else Path(args.plan).resolve().parent
    report = execute_plan(
        plan,
        artifacts_dir=artifacts,
        plan_path=Path(args.plan).resolve(),
        inputs_path=args.inputs,
        disk_path=args.disk,
        write_layer=layer,
        sign_key=key,
    )
    summary = {
        "status": report["status"],
        "plan_id": report.get("plan_id"),
        "artifacts": report.get("artifacts"),
        "totals": report.get("totals"),
        "certificate": report.get("certificate"),
        "abort": report.get("abort"),
        "message": report.get("message"),
    }
    _print_json(summary)
    if report["status"] == "completed":
        return 0
    if report["status"] in ("plan_invalid", "refused"):
        return 2
    return 4


def _cmd_verify(args: argparse.Namespace) -> int:
    key = load_signing_key(args.sign_key)
    report = verify_credentials(
        plan_path=args.plan,
        receipts_path=args.receipts,
        certificate_path=args.certificate,
        disk_path=args.disk,
        sign_key=key,
    )
    _print_json(report)
    return 0 if report["ok"] else 1


def _cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run_demo

    return run_demo(out_root=args.out)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Reference-safe directory retirement: plan, verify, and "
        "execute block-level release on a real disk image.",
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scenario", help="materialize a demo scenario")
    p.add_argument("--dir", required=True)
    p.add_argument("--kind", choices=["main", "decom"], default="main")
    p.set_defaults(func=_cmd_scenario)

    p = sub.add_parser("plan", help="build a retirement plan")
    p.add_argument("--inputs", required=True, help="request manifest JSON")
    p.add_argument("--strategy", choices=["pointwise", "whole-disk"], default="pointwise")
    p.add_argument("--plan", help="output plan JSON path (default next to inputs)")
    p.add_argument("--fill-byte", type=lambda s: int(s, 0), default=0,
                   help="wipe fill byte (default 0x00)")
    p.set_defaults(func=_cmd_plan)

    p = sub.add_parser("validate", help="validate a plan against current state")
    p.add_argument("--plan", required=True)
    p.add_argument("--inputs", help="override inputs manifest path")
    p.set_defaults(func=_cmd_validate)

    p = sub.add_parser("execute", help="execute a plan")
    p.add_argument("--plan", required=True)
    p.add_argument("--inputs", help="override inputs manifest path")
    p.add_argument("--disk", help="override disk image path")
    p.add_argument("--artifacts-dir", help="directory for receipts/report")
    p.add_argument(
        "--fault",
        default=None,
        help="fault injection: none|short:<n>|random-short:<seed>:<min>:<max>|"
        "zero|eio[:after]",
    )
    p.add_argument("--sign-key", help="HMAC-SHA256 signing key file")
    p.set_defaults(func=_cmd_execute)

    p = sub.add_parser("verify", help="verify receipts/certificate against disk")
    p.add_argument("--plan", required=True)
    p.add_argument("--receipts", help="receipts.jsonl path (pointwise)")
    p.add_argument("--certificate", help="whole-disk certificate JSON path")
    p.add_argument("--disk", help="override disk image path")
    p.add_argument("--sign-key", help="HMAC key file used for signatures")
    p.set_defaults(func=_cmd_verify)

    p = sub.add_parser("demo", help="run the full end-to-end demonstration")
    p.add_argument("--out", help="demo output directory (default ./out/demo-<ts>)")
    p.set_defaults(func=_cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:  # noqa: BLE001 - top-level CLI boundary
        print(f"[error] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
