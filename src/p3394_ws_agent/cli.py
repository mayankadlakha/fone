"""Command-line interface for the standalone workspace agent."""

from __future__ import annotations

import argparse
import shutil
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from p3394.operator.config import OperatorConfigError, load_config
from p3394.operator.state_dir import StateDirLayout
from p3394_ws_agent.config import (
    WsAgentConfig,
    WsAgentConfigError,
    load_system_prompt,
    resolve_state_paths,
    resolve_system_prompt_path,
)
from p3394_ws_agent.llm.base import LLMClient, ProviderConfigurationError, redact
from p3394_ws_agent.llm.providers import (
    ProviderSelection,
    build_llm_client,
    load_effective_env,
    resolve_provider,
    validate_provider_secret,
)
from p3394_ws_agent.loop import LoopConfig
from p3394_ws_agent.runtime import AgentSession, format_turn_output, summarize_transcript
from p3394_ws_agent.tools import Tool, build_default_tool_registry

__all__ = ["CliError", "RuntimeContext", "build_parser", "main"]


class CliError(RuntimeError):
    """Fail-fast CLI error with a user-facing message."""


@dataclass(frozen=True)
class RuntimeContext:
    """Resolved runtime state for one ``ws-agent`` process."""

    project_root: Path
    config_path: Path
    config: WsAgentConfig
    prompt_text: str
    prompt_path: Path
    prompt_is_default: bool
    provider: ProviderSelection
    tools: dict[str, Tool]
    llm: LLMClient


LLMFactory = Callable[[ProviderSelection, str], LLMClient]


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    llm_factory: LLMFactory | None = None,
) -> int:
    """Run the ``ws-agent`` CLI."""
    parser = build_parser()
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        return _dispatch(
            args,
            stdin=stdin or sys.stdin,
            stdout=out,
            stderr=err,
            llm_factory=llm_factory,
        )
    except CliError as exc:
        print(f"ws-agent: {redact(str(exc))}", file=err)
        return 2
    except (ProviderConfigurationError, WsAgentConfigError) as exc:
        print(f"ws-agent: {redact(str(exc))}", file=err)
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted.", file=err)
        return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the command parser."""
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--model",
        default=argparse.SUPPRESS,
        help="Override ws_agent.model for this process.",
    )
    common.add_argument(
        "--allow-shell",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable shell for this process.",
    )
    common.add_argument(
        "--tools",
        dest="tools_override",
        default=argparse.SUPPRESS,
        help="Comma-separated active tool override for this process.",
    )

    parser = argparse.ArgumentParser(
        prog="ws-agent",
        description="Persistent terminal client for the standalone P3394 workspace agent.",
        parents=[common],
    )
    subparsers = parser.add_subparsers(dest="command")

    run_parser = subparsers.add_parser("run", parents=[common], help="Run one prompt file.")
    run_parser.add_argument("--prompt-file", type=Path, required=True)

    tools_parser = subparsers.add_parser("tools", parents=[common], help="Show tools.")
    group = tools_parser.add_mutually_exclusive_group()
    group.add_argument("--active", action="store_true", help="Show active tools.")
    group.add_argument("--available", action="store_true", help="Show all built-in tools.")

    subparsers.add_parser("doctor", parents=[common], help="Validate workspace-agent setup.")
    return parser


def _dispatch(
    args: argparse.Namespace,
    *,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
    llm_factory: LLMFactory | None,
) -> int:
    command = args.command or "interactive"
    if command == "interactive":
        context = _load_runtime_context(args, llm_factory=llm_factory)
        return _run_interactive(context, stdin=stdin, stdout=stdout, stderr=stderr)
    if command == "run":
        context = _load_runtime_context(args, llm_factory=llm_factory)
        return _run_prompt_file(args, context=context, stdout=stdout)
    if command == "tools":
        return _run_tools(args, stdout=stdout)
    if command == "doctor":
        return _run_doctor(args, stdout=stdout)
    raise CliError(f"unknown command: {command}")


def _load_runtime_context(
    args: argparse.Namespace,
    *,
    llm_factory: LLMFactory | None,
) -> RuntimeContext:
    project_root = Path.cwd()
    config = _load_ws_config(project_root)
    config = _apply_session_overrides(config, args)
    prompt = load_system_prompt(config, project_root=project_root)
    provider = resolve_provider(config.model)
    env = load_effective_env(project_root=project_root)
    api_key = validate_provider_secret(provider, env)
    tools = _active_tools(config, project_root=project_root)
    factory = llm_factory or (lambda selection, secret: build_llm_client(selection, api_key=secret))
    llm = factory(provider, api_key)
    return RuntimeContext(
        project_root=project_root,
        config_path=project_root / ".p3394/config.yaml",
        config=config,
        prompt_text=prompt.text,
        prompt_path=prompt.source,
        prompt_is_default=prompt.is_default,
        provider=provider,
        tools=tools,
        llm=llm,
    )


def _load_ws_config(project_root: Path) -> WsAgentConfig:
    try:
        return load_config(StateDirLayout(root=project_root / ".p3394")).ws_agent
    except OperatorConfigError as exc:
        raise CliError(str(exc)) from exc


def _apply_session_overrides(config: WsAgentConfig, args: argparse.Namespace) -> WsAgentConfig:
    updated = config
    model = getattr(args, "model", None)
    if model:
        updated = updated.model_copy(update={"model": model})
    if getattr(args, "allow_shell", False):
        shell = updated.shell.model_copy(update={"enabled": True})
        updated = updated.model_copy(update={"shell": shell})
    tools_override = getattr(args, "tools_override", None)
    if tools_override:
        updated = updated.model_copy(update={"active_tools": _parse_tools_override(tools_override)})
    return updated


def _parse_tools_override(value: str) -> tuple[str, ...]:
    tools = tuple(part.strip() for part in value.split(",") if part.strip())
    if not tools:
        raise CliError("--tools must include at least one tool name")
    return tools


def _active_tools(config: WsAgentConfig, *, project_root: Path) -> dict[str, Tool]:
    try:
        return build_default_tool_registry(config=config, project_root=project_root).activate(
            config.active_tools,
            shell_enabled=config.shell.enabled,
        )
    except Exception as exc:
        raise CliError(str(exc)) from exc


def _run_prompt_file(args: argparse.Namespace, *, context: RuntimeContext, stdout: TextIO) -> int:
    prompt_file = args.prompt_file
    try:
        prompt = prompt_file.read_text(encoding="utf-8")
    except OSError as exc:
        raise CliError(f"failed to read prompt file {prompt_file}: {exc}") from exc
    session = _new_session(context)
    result = session.ask(prompt)
    print(format_turn_output(result, include_observations=True), file=stdout)
    return 0


def _run_interactive(
    context: RuntimeContext,
    *,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    session = _new_session(context)
    interactive = bool(getattr(stdin, "isatty", lambda: False)())
    print("ws-agent ready. Type /quit to exit.", file=stdout)
    while True:
        try:
            if interactive:
                print("> ", end="", file=stdout, flush=True)
            line = stdin.readline()
        except KeyboardInterrupt:
            print("\nInterrupted.", file=stderr)
            return 0
        if line == "":
            if interactive:
                print("", file=stdout)
            return 0
        prompt = line.strip()
        if not prompt:
            continue
        if prompt.startswith("/"):
            should_continue = _handle_slash(prompt, session=session, context=context, stdout=stdout)
            if not should_continue:
                return 0
            continue
        try:
            result = session.ask(prompt)
        except KeyboardInterrupt:
            print("\nInterrupted.", file=stderr)
            return 0
        print(format_turn_output(result, include_observations=True), file=stdout)


def _new_session(context: RuntimeContext) -> AgentSession:
    return AgentSession(
        llm=context.llm,
        tools=context.tools,
        loop_config=LoopConfig(system_prompt=context.prompt_text),
    )


def _handle_slash(
    command: str,
    *,
    session: AgentSession,
    context: RuntimeContext,
    stdout: TextIO,
) -> bool:
    if command in {"/quit", "/exit"}:
        print("Bye.", file=stdout)
        return False
    if command == "/tools":
        _print_names("active tools", tuple(context.tools), stdout=stdout)
        return True
    if command == "/tools available":
        registry = build_default_tool_registry(
            config=context.config,
            project_root=context.project_root,
        )
        _print_names("available tools", tuple(registry.available), stdout=stdout)
        return True
    if command == "/model":
        print(
            f"model: {context.provider.model}\nprovider: {context.provider.provider}",
            file=stdout,
        )
        return True
    if command == "/prompt":
        source = "default" if context.prompt_is_default else "project"
        print(f"prompt: {context.prompt_path}\nsource: {source}\nloaded: yes", file=stdout)
        return True
    if command == "/transcript":
        summary = summarize_transcript(session.transcript)
        print(f"transcript messages: {summary.count}", file=stdout)
        for line in summary.lines:
            print(line, file=stdout)
        return True
    if command == "/clear":
        print("Type /clear yes to clear the in-process transcript.", file=stdout)
        return True
    if command == "/clear yes":
        session.clear()
        print("Transcript cleared.", file=stdout)
        return True
    print(f"Unknown slash command: {command}", file=stdout)
    return True


def _run_tools(args: argparse.Namespace, *, stdout: TextIO) -> int:
    project_root = Path.cwd()
    config = _apply_session_overrides(_load_ws_config(project_root), args)
    registry = build_default_tool_registry(config=config, project_root=project_root)
    if getattr(args, "available", False):
        _print_names("available tools", tuple(registry.available), stdout=stdout)
        return 0
    try:
        active = registry.activate(config.active_tools, shell_enabled=config.shell.enabled)
    except Exception as exc:
        raise CliError(str(exc)) from exc
    _print_names("active tools", tuple(active), stdout=stdout)
    return 0


def _print_names(title: str, names: tuple[str, ...], *, stdout: TextIO) -> None:
    print(f"{title}:", file=stdout)
    for name in names:
        print(f"- {name}", file=stdout)


def _run_doctor(args: argparse.Namespace, *, stdout: TextIO) -> int:
    project_root = Path.cwd()
    problems = 0
    print("ws-agent doctor", file=stdout)
    print(f"project_root: {project_root}", file=stdout)
    print(f"config: {project_root / '.p3394/config.yaml'}", file=stdout)
    try:
        config = _apply_session_overrides(_load_ws_config(project_root), args)
        print("config_status: ok", file=stdout)
    except CliError as exc:
        print(f"config_status: error ({redact(str(exc))})", file=stdout)
        return 1

    problems += _doctor_prompt(config, project_root=project_root, stdout=stdout)
    problems += _doctor_provider(config, project_root=project_root, stdout=stdout)
    problems += _doctor_tools(config, project_root=project_root, stdout=stdout)
    _doctor_paths(config, project_root=project_root, stdout=stdout)
    _doctor_arena(config, stdout=stdout)
    if shutil.which("fone"):
        print("fone: available", file=stdout)
    else:
        print("fone: missing", file=stdout)
        problems += 1
    print(f"status: {'ok' if problems == 0 else 'problems'}", file=stdout)
    return 0 if problems == 0 else 1


def _doctor_prompt(config: WsAgentConfig, *, project_root: Path, stdout: TextIO) -> int:
    try:
        path, is_default = resolve_system_prompt_path(config, project_root=project_root)
        load_system_prompt(config, project_root=project_root)
    except WsAgentConfigError as exc:
        print(f"prompt: error ({redact(str(exc))})", file=stdout)
        return 1
    source = "default" if is_default else "project"
    print(f"prompt: ok ({source}, {path})", file=stdout)
    return 0


def _doctor_provider(config: WsAgentConfig, *, project_root: Path, stdout: TextIO) -> int:
    try:
        provider = resolve_provider(config.model)
    except ProviderConfigurationError as exc:
        print(f"provider: error ({redact(str(exc))})", file=stdout)
        return 1
    env = load_effective_env(project_root=project_root)
    print(f"model: {provider.model}", file=stdout)
    print(f"provider: {provider.provider}", file=stdout)
    try:
        validate_provider_secret(provider, env)
    except ProviderConfigurationError:
        print(f"secret {provider.secret_env_var}: missing", file=stdout)
        return 1
    print(f"secret {provider.secret_env_var}: present", file=stdout)
    return 0


def _doctor_tools(config: WsAgentConfig, *, project_root: Path, stdout: TextIO) -> int:
    registry = build_default_tool_registry(config=config, project_root=project_root)
    print(f"available_tools: {', '.join(registry.available)}", file=stdout)
    try:
        active = registry.activate(config.active_tools, shell_enabled=config.shell.enabled)
    except Exception as exc:
        print(f"active_tools: error ({redact(str(exc))})", file=stdout)
        return 1
    print(f"active_tools: {', '.join(active)}", file=stdout)
    print(f"shell.enabled: {config.shell.enabled}", file=stdout)
    print(f"shell.allowlist: {', '.join(config.shell.allowlist)}", file=stdout)
    print(f"files.roots: {', '.join(str(root) for root in config.files.roots)}", file=stdout)
    return 0


def _doctor_paths(config: WsAgentConfig, *, project_root: Path, stdout: TextIO) -> None:
    paths = resolve_state_paths(config, project_root=project_root)
    print(f"state_root: {paths.root}", file=stdout)
    print(f"sessions: {paths.sessions}", file=stdout)
    print(f"arena_cursors: {paths.arena_cursors}", file=stdout)
    print(f"cache: {paths.cache}", file=stdout)
    print(f"logs: {paths.logs}", file=stdout)
    for key, value in paths.p3394_environment.items():
        print(f"{key}: {value}", file=stdout)


def _doctor_arena(config: WsAgentConfig, *, stdout: TextIO) -> None:
    print(f"arena.default_peer: {config.arena.default_peer}", file=stdout)
    print(f"arena.default_arena_id: {config.arena.default_arena_id}", file=stdout)
