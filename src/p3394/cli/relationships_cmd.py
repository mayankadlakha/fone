"""``fone relationships`` subcommand group — relationship-mapping rules CRUD.

# Plan: plan/phase-m-auth-uplift.md §"Server-side uplift" §2

Subcommands:
  fone relationships add --match-person GLOB --match-org GLOB --match-role GLOB
                          --relationship REL [--comment STR] [--at-position N]
  fone relationships list [--show-comment]
  fone relationships edit N [--match-person GLOB] [--match-org GLOB]
                             [--match-role GLOB] [--relationship REL]
                             [--comment STR]
  fone relationships rm N
  fone relationships test <person> <org> <role>

Where N is the 1-based position from ``list`` output.

Exit codes:
  0  Success.
  1  Operational failure (index out of range, file parse error).
  2  Usage error (missing required argument, invalid option).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from p3394.security.relationship_rules import (
    RelationshipMatchPattern,
    RelationshipRule,
    RelationshipRulesError,
    add_rule,
    list_rules,
    remove_rule,
    update_rule,
)
from p3394.umf import Relationship, ServicePrincipal

__all__ = ["register"]


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    """Register ``relationships`` subcommand group onto the top-level subparsers."""
    rel_parser = subparsers.add_parser(
        "relationships",
        help="Manage the inbound relationship-mapping rules (~/.p3394/relationships.yaml).",
        description=(
            "CRUD for the ordered first-match relationship rules.\n"
            "Rules map ServicePrincipal(person, org, role) patterns to a\n"
            "Relationship (client, owner, peer, administrator, anonymous).\n"
            "Order matters: the first matching rule wins.\n"
            "\n"
            "Glob matching uses fnmatch semantics:\n"
            "  *  matches any sequence of characters\n"
            "  ?  matches any single character\n"
            "  [seq]  character class\n"
            "\n"
            "Exit codes:\n"
            "   0  Success.\n"
            "   1  Operational failure.\n"
            "   2  Usage error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    rel_sub = rel_parser.add_subparsers(dest="relationships_command", metavar="<subcommand>")
    rel_parser.set_defaults(func=_no_subcommand)

    # --- add ---
    add_parser = rel_sub.add_parser(
        "add",
        help="Add a relationship-mapping rule.",
        description=(
            "Add a new first-match rule. Order matters — use --at-position to\n"
            "insert at a specific 1-based index; default is append.\n"
            "\n"
            "Pattern fields use fnmatch globs. Omitting a field means wildcard.\n"
            "An entry with all fields omitted is an explicit catch-all; a\n"
            "comment is strongly recommended."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    add_parser.add_argument(
        "--match-person",
        default=None,
        metavar="GLOB",
        help="fnmatch glob for principal.person. Omit for wildcard.",
    )
    add_parser.add_argument(
        "--match-org",
        default=None,
        metavar="GLOB",
        help="fnmatch glob for principal.org. Omit for wildcard.",
    )
    add_parser.add_argument(
        "--match-role",
        default=None,
        metavar="GLOB",
        help="fnmatch glob for principal.role. Omit for wildcard.",
    )
    add_parser.add_argument(
        "--relationship",
        required=True,
        choices=[r.value for r in Relationship],
        metavar="{" + "|".join(r.value for r in Relationship) + "}",
        help="Relationship to assign when this rule fires.",
    )
    add_parser.add_argument(
        "--comment",
        default=None,
        metavar="STR",
        help="Operator note (required for catch-all rules; recommended for all).",
    )
    add_parser.add_argument(
        "--at-position",
        type=int,
        default=None,
        metavar="N",
        help="1-based position to insert (default: append).",
    )
    add_parser.set_defaults(func=cmd_add)

    # --- list ---
    list_parser = rel_sub.add_parser(
        "list",
        help="List all rules (numbered, match patterns, relationship).",
    )
    list_parser.add_argument(
        "--show-comment",
        action="store_true",
        default=False,
        help="Include comments in the output.",
    )
    list_parser.set_defaults(func=cmd_list)

    # --- edit ---
    edit_parser = rel_sub.add_parser(
        "edit",
        help="Update a rule at 1-based position N.",
        description="Update one or more fields of an existing rule. N is from 'list' output.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    edit_parser.add_argument("n", type=int, metavar="N", help="1-based rule position to edit.")
    edit_parser.add_argument("--match-person", default=None, metavar="GLOB")
    edit_parser.add_argument("--match-org", default=None, metavar="GLOB")
    edit_parser.add_argument("--match-role", default=None, metavar="GLOB")
    edit_parser.add_argument(
        "--relationship",
        default=None,
        choices=[r.value for r in Relationship],
        metavar="{" + "|".join(r.value for r in Relationship) + "}",
    )
    edit_parser.add_argument("--comment", default=None, metavar="STR")
    edit_parser.set_defaults(func=cmd_edit)

    # --- rm ---
    rm_parser = rel_sub.add_parser(
        "rm",
        help="Remove the rule at 1-based position N.",
    )
    rm_parser.add_argument("n", type=int, metavar="N", help="1-based rule position to remove.")
    rm_parser.set_defaults(func=cmd_rm)

    # --- test ---
    test_parser = rel_sub.add_parser(
        "test",
        help="Test which rule matches a given (person, org, role) triple.",
        description=(
            "Shows the first matching rule (with its position) and the resulting\n"
            "relationship, or 'NO-RULE-MATCH' with the principal echoed back."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    test_parser.add_argument("person", metavar="<person>", help="Principal person field.")
    test_parser.add_argument("org", metavar="<org>", help="Principal org field.")
    test_parser.add_argument("role", metavar="<role>", help="Principal role field.")
    test_parser.set_defaults(func=cmd_test)


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------


def _no_subcommand(args: argparse.Namespace) -> int:
    print(
        "fone relationships: a subcommand is required.  "
        "Use 'fone relationships --help' for the list of subcommands.",
        file=sys.stderr,
    )
    return 2


def _file_path(args: argparse.Namespace) -> Path | None:
    """Return the override file path if set in args, else None."""
    raw = getattr(args, "relationships_file", None)
    return Path(raw) if raw else None


def cmd_add(args: argparse.Namespace) -> int:
    """Handle ``fone relationships add``."""
    match = RelationshipMatchPattern(
        person=args.match_person,
        org=args.match_org,
        role=args.match_role,
    )
    rel_value = args.relationship
    try:
        relationship = Relationship(rel_value)
    except ValueError:
        print(
            f"fone relationships add: invalid relationship '{rel_value}'.",
            file=sys.stderr,
        )
        return 2

    rule = RelationshipRule(
        match=match,
        relationship=relationship,
        comment=args.comment,
    )
    try:
        add_rule(rule, path=_file_path(args), at_position=args.at_position)
    except RelationshipRulesError as exc:
        print(f"fone relationships add: {exc}", file=sys.stderr)
        return 1
    pos = args.at_position if args.at_position is not None else "end"
    print(f"Added rule (position: {pos}).")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    """Handle ``fone relationships list``."""
    try:
        rules = list_rules(path=_file_path(args))
    except Exception as exc:
        print(f"fone relationships list: {exc}", file=sys.stderr)
        return 1

    if not rules:
        print("No relationship rules found. Run 'fone relationships add' to create one.")
        return 0

    for i, rule in enumerate(rules, start=1):
        m = rule.match
        parts = []
        if m.person is not None:
            parts.append(f"person={m.person!r}")
        if m.org is not None:
            parts.append(f"org={m.org!r}")
        if m.role is not None:
            parts.append(f"role={m.role!r}")
        match_str = ", ".join(parts) if parts else "(catch-all)"
        line = f"  {i:3d}.  [{match_str}] → {rule.relationship}"
        if args.show_comment and rule.comment:
            line += f"  # {rule.comment}"
        print(line)
    return 0


def cmd_edit(args: argparse.Namespace) -> int:
    """Handle ``fone relationships edit N ...``."""
    try:
        rules = list_rules(path=_file_path(args))
    except Exception as exc:
        print(f"fone relationships edit: {exc}", file=sys.stderr)
        return 1

    idx = args.n - 1
    if idx < 0 or idx >= len(rules):
        print(
            f"fone relationships edit: index {args.n} is out of range " f"(1..{len(rules)}).",
            file=sys.stderr,
        )
        return 1

    existing = rules[idx]
    # Apply only the fields that were explicitly provided.
    new_person = args.match_person if args.match_person is not None else existing.match.person
    new_org = args.match_org if args.match_org is not None else existing.match.org
    new_role = args.match_role if args.match_role is not None else existing.match.role

    rel_str = args.relationship if args.relationship is not None else existing.relationship.value
    try:
        new_relationship = Relationship(rel_str)
    except ValueError:
        print(
            f"fone relationships edit: invalid relationship '{rel_str}'.",
            file=sys.stderr,
        )
        return 2

    new_comment = args.comment if args.comment is not None else existing.comment

    new_rule = RelationshipRule(
        match=RelationshipMatchPattern(person=new_person, org=new_org, role=new_role),
        relationship=new_relationship,
        comment=new_comment,
    )
    try:
        update_rule(args.n, new_rule, path=_file_path(args))
    except RelationshipRulesError as exc:
        print(f"fone relationships edit: {exc}", file=sys.stderr)
        return 1
    print(f"Updated rule at position {args.n}.")
    return 0


def cmd_rm(args: argparse.Namespace) -> int:
    """Handle ``fone relationships rm N``."""
    try:
        remove_rule(args.n, path=_file_path(args))
    except RelationshipRulesError as exc:
        print(f"fone relationships rm: {exc}", file=sys.stderr)
        return 1
    print(f"Removed rule at position {args.n}.")
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    """Handle ``fone relationships test <person> <org> <role>``."""
    principal = ServicePrincipal(person=args.person, org=args.org, role=args.role)
    try:
        rules = list_rules(path=_file_path(args))
    except Exception as exc:
        print(f"fone relationships test: {exc}", file=sys.stderr)
        return 1

    for i, rule in enumerate(rules, start=1):
        if rule.matches(principal):
            m = rule.match
            parts = []
            if m.person is not None:
                parts.append(f"person={m.person!r}")
            if m.org is not None:
                parts.append(f"org={m.org!r}")
            if m.role is not None:
                parts.append(f"role={m.role!r}")
            match_str = ", ".join(parts) if parts else "(catch-all)"
            print(f"Rule {i} matched: [{match_str}] → {rule.relationship}")
            if rule.comment:
                print(f"  Comment: {rule.comment}")
            print(f"Relationship: {rule.relationship}")
            return 0

    # No rule matched.
    print(
        f"NO-RULE-MATCH: no rule matches principal "
        f"(person={args.person!r}, org={args.org!r}, role={args.role!r})."
    )
    return 0
