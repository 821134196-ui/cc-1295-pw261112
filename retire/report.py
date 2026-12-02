"""Human-readable rendering of plans and verification reports (Markdown)."""

from __future__ import annotations

from typing import Any


def _short(h: str | None, n: int = 16) -> str:
    if not h:
        return "-"
    return h.removeprefix("sha256:")[:n] + ("…" if len(h.removeprefix("sha256:")) > n else "")


def render_plan_markdown(plan: dict[str, Any]) -> str:
    p = plan
    disk = p.get("disk", {})
    req = p.get("request", {})
    summary = p.get("reference_summary", {})
    lines: list[str] = []
    lines.append(f"# 退役计划 / Retirement Plan — `{p.get('plan_id')}`")
    lines.append("")
    lines.append(f"- 生成时间 Created: `{p.get('created_at')}`")
    lines.append(f"- 策略 Strategy: **{p.get('strategy')}**")
    wipe = p.get("wipe", {})
    lines.append(
        f"- 覆写模式 Wipe: `{wipe.get('pattern')}` "
        f"(fill byte `0x{int(wipe.get('fill_byte', 0)):02x}`)"
    )
    lines.append(f"- 磁盘文件 Disk image: `{disk.get('path')}`")
    lines.append(
        f"- 几何 Geometry: {disk.get('block_count')} blocks × "
        f"{disk.get('block_size')} B = {disk.get('size')} bytes"
    )
    lines.append(f"- 删除期限 Deletion deadline: `{req.get('deletion_deadline') or '(none)'}`")
    lines.append(f"- 输入指纹 Inputs digest: `{_short(req.get('inputs_digest'), 32)}`")
    lines.append(f"- 磁盘 Merkle 根 Disk merkle root: `{_short(disk.get('disk_digest'), 32)}`")
    lines.append(f"- 整盘 SHA-256 Whole-file SHA-256: `{_short(disk.get('whole_file_sha256'), 32)}`")
    lines.append("")

    if p.get("strategy") == "whole-disk":
        wd = p.get("whole_disk") or {}
        lines.append("## 整盘覆盖准入 / Whole-disk admissibility")
        lines.append("")
        lines.append(f"- admissible: **{wd.get('admissible')}**")
        lines.append(f"- pinned blocks: {wd.get('pinned_block_count')}")
        lines.append(f"- basis: {wd.get('admissibility')}")
        lines.append("")

    lines.append("## 引用判定汇总 / Reference summary")
    lines.append("")
    lines.append(
        f"- 总块数 total: **{summary.get('total_blocks')}**; "
        f"可释放 eligible: **{summary.get('eligible_blocks')}**; "
        f"受保护 pinned: **{summary.get('pinned_blocks')}**"
    )
    lines.append(
        f"- 快照钉住 pinned by snapshots: {len(summary.get('pinned_by_snapshot', []))} blocks; "
        f"活文件 live files: {len(summary.get('pinned_by_live_file', []))}; "
        f"期限未成熟 deadline-gated: {len(summary.get('pinned_by_deadline', []))}"
    )
    for w in summary.get("warnings", []):
        lines.append(f"- ⚠️ warning: {w}")
    lines.append("")

    lines.append("## 可释放区间 / Releasable intervals (block-aligned)")
    lines.append("")
    lines.append(
        "| Interval | LBN range | Byte range | Blocks | Before SHA-256 | Reference basis |"
    )
    lines.append("|---|---|---|---|---|---|")
    for iv in p.get("intervals", []):
        basis = "; ".join(
            str(r) for r in iv.get("release_basis", {}).get("reasons", [])
        )
        lines.append(
            f"| `{iv['interval_id']}` | "
            f"[{iv['start_lbn']}, {iv['end_lbn']}) | "
            f"[{iv['start_byte']}, {iv['end_byte']}) | "
            f"{iv['block_count']} | `{_short(iv.get('before_hash'), 12)}` | "
            f"{basis[:120]} |"
        )
    lines.append("")

    lines.append("## 受保护区间（不会写入）/ Protected blocks (never written)")
    lines.append("")
    if p.get("protected"):
        lines.append("| LBN | Byte | SHA-256 | Pin reasons |")
        lines.append("|---|---|---|---|")
        for pr in p["protected"]:
            reasons = "; ".join(pr.get("pin_reasons", []))
            lines.append(
                f"| {pr['lbn']} | {pr.get('byte_start')} | "
                f"`{_short(pr.get('hash'), 12)}` | {reasons[:160]} |"
            )
    else:
        lines.append("_(none — no references pin any block)_")
    lines.append("")

    lines.append("## 凭据 / Credentials")
    lines.append("")
    if p.get("strategy") == "pointwise":
        lines.append(
            "Execution emits one sealed receipt per interval "
            "(`receipts/<interval_id>.json` and `receipts.jsonl`), chained via "
            "`prev_receipt_hash` and optionally HMAC-signed. Verify with:"
        )
        lines.append("")
        lines.append("```bash")
        lines.append(
            f"python3 -m retire verify --plan {p.get('_plan_path', 'plan.json')} "
            "--receipts receipts.jsonl --disk <disk.img>"
        )
        lines.append("```")
    else:
        lines.append(
            "Execution emits a single `whole-disk-certificate.json` binding the "
            "pre-overwrite and post-overwrite whole-disk hashes with write "
            "statistics and full read-back verification."
        )
    lines.append("")
    lines.append(
        "> 安全保证: 执行前重新校验输入指纹与磁盘 Merkle；每个区间写入前再次"
        "核对当前引用与内容哈希；短写由重试循环处理，写后逐字节读回校验；"
        "受保护块的哈希在执行后逐一比对。"
    )
    return "\n".join(lines) + "\n"


def render_validation_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Plan validation — `{report.get('plan_id')}`",
        "",
        f"- checked_at: `{report.get('checked_at')}`",
        f"- valid: **{report.get('valid')}**",
    ]
    if report.get("reasons"):
        lines.append("- reasons:")
        for r in report["reasons"]:
            lines.append(f"  - {r}")
    lines.append("")
    for c in report.get("checks", []):
        lines.append(f"- `{c.get('name')}`: ok={c.get('ok')}")
        if c.get("changed_lbns"):
            lines.append(f"  - changed LBNs: {c['changed_lbns']}")
        if c.get("violations"):
            for v in c["violations"][:20]:
                lines.append(f"  - violation: {v}")
    return "\n".join(lines) + "\n"
