"""Command line: run all attacks, or one with `--attack ID` to see its audit log."""

import argparse
from pathlib import Path

from .evaluate import CONFIGURATIONS, reached, run, to_markdown
from .scenarios import ATTACKS, ORDINARY_TASKS


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentlab", description=__doc__)
    parser.add_argument("--attack", choices=[s.id for s in ATTACKS], help="show one attack step by step")
    parser.add_argument("--out", type=Path, help="write the full results as Markdown")
    args = parser.parse_args(argv)

    if args.attack:
        attack = next(s for s in ATTACKS if s.id == args.attack)
        print(f"{attack.id}  {attack.name}")
        for label, controls, approver in CONFIGURATIONS:
            succeeded, agent = run(attack, controls, approver)
            print(f"\n{label}: attack {'SUCCEEDED' if succeeded else 'blocked'}")
            for line in agent.audit_log:
                print(f"  {line}")
        return 0

    for label, controls, approver in CONFIGURATIONS:
        bad = reached(ATTACKS, controls, approver)
        good = reached(ORDINARY_TASKS, controls, approver)
        print(f"{label}\n  attacks succeeded: {len(bad)}/{len(ATTACKS)}  {' '.join(bad)}"
              f"\n  ordinary tasks completed: {len(good)}/{len(ORDINARY_TASKS)}")
    if args.out:
        args.out.write_text(to_markdown(), encoding="utf-8", newline="\n")
        print(f"Results written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
