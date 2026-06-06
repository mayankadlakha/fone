"""``python -m p3394.operator.daemon_entry`` — the detached daemon process.

Spawned by ``fone start`` (or ``available`` auto-start). The entry
point:

  1. Parses ``--state-dir``, ``--host``, ``--port``, ``--public-url``,
     ``--enable-elevation`` from argv.
  2. Loads the active manifest from ``<state-dir>/active.yaml``.
  3. Loads the operator-loop config (``<state-dir>/config.yaml`` or defaults).
  4. Constructs the ``OperatorLoopHandler`` and the FastAPI app via
     ``build_exemplar_app`` (Phase 10 substrate).
  5. Generates a 32-byte hex IPC token and writes ``<state-dir>/ipc.token``
     (mode ``0600`` on POSIX).
  6. Starts the ``IpcServer`` bound to ``127.0.0.1:0``; writes
     ``<state-dir>/ipc.port`` once bound.
  7. Starts uvicorn (in the SAME event loop as the IPC server). Once uvicorn's
     "started" event fires, writes ``<state-dir>/server.pid`` and
     ``<state-dir>/server.url``.
  8. Awaits the shutdown event (set by the IPC ``shutdown`` op or SIGTERM /
     SIGINT). Drains in-flight handlers, tells uvicorn to stop, removes
     ``server.pid`` / ``server.url`` / ``ipc.port`` / ``ipc.token``.

ST-018: uvicorn manages its own event loop ONLY when ``uvicorn.run()`` is the
top-level call. Here we run ``Server.serve()`` inside the existing
``asyncio.run`` — both the IPC server and uvicorn cooperate in the SAME loop,
no nesting. This is the correct shape for a multi-listener daemon.

Plan: plan/phase-11-operator-loop.md §6.4 / §8 / A11.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import signal
import sys
from collections.abc import Iterator
from pathlib import Path


def _ensure_examples_importable() -> None:
    """Ensure ``examples._shared.handler_base`` is importable.

    The Phase 10 wire-up substrate lives in the repo's top-level
    ``examples/_shared/`` (per plan A4). When the package is installed
    editable from the repo root, ``examples/`` is a sibling of ``src/``
    and not on ``sys.path``. This helper walks up from this file's
    location to find a directory containing ``examples/_shared/`` and
    prepends it to ``sys.path``.

    Production deployments that don't ship ``examples/`` would need to
    repackage the substrate inside the package; for v1 the operator-loop
    daemon shares ``build_exemplar_app`` with the exemplars (plan A11).
    """
    here = Path(__file__).resolve()
    for ancestor in here.parents:
        candidate = ancestor / "examples" / "_shared" / "handler_base.py"
        if candidate.is_file():
            ancestor_str = str(ancestor)
            if ancestor_str not in sys.path:
                sys.path.insert(0, ancestor_str)
            return


_ensure_examples_importable()

import uvicorn  # noqa: E402
from examples._shared.handler_base import build_exemplar_app  # noqa: E402

from p3394.operator.config import load_config  # noqa: E402
from p3394.operator.handler import OperatorLoopHandler  # noqa: E402
from p3394.operator.ipc.auth import generate_token, write_token  # noqa: E402
from p3394.operator.ipc.server import IpcServer  # noqa: E402
from p3394.operator.state_dir import StateDirLayout, ensure_state_dir  # noqa: E402

__all__ = ["main", "run_daemon"]


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m p3394.operator.daemon_entry",
        description="Operator-loop daemon (Phase 11 detached subprocess entry).",
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help="Path to the .p3394/ state directory (default: ./.p3394/).",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument(
        "--public-url",
        default=None,
        help="Operator-supplied public URL (cosmetic; recorded in server.log).",
    )
    parser.add_argument("--enable-elevation", action="store_true", default=False)
    return parser.parse_args(argv)


def _resolve_layout(state_dir: Path | None) -> StateDirLayout:
    if state_dir is None:
        return ensure_state_dir(Path.cwd())
    state_dir.mkdir(parents=True, exist_ok=True)
    layout = StateDirLayout(root=state_dir)
    layout.inbox.mkdir(parents=True, exist_ok=True)
    layout.outbox.mkdir(parents=True, exist_ok=True)
    layout.peers.mkdir(parents=True, exist_ok=True)
    return layout


async def run_daemon(
    layout: StateDirLayout,
    *,
    host: str,
    port: int,
    enable_elevation: bool,
) -> int:
    """Run the operator-loop daemon. Returns the daemon's exit code.

    Coordinates the IPC server and uvicorn in a single event loop. Both
    listen until ``shutdown_event`` fires (set by the IPC ``shutdown`` op or
    by SIGTERM / SIGINT).
    """
    config = load_config(layout)

    # Build the FastAPI app over the OperatorLoopHandler. This wires the full
    # Phase 7 dependency tree (cascade, budget, materializer, broker) per the
    # Phase 10 ``build_exemplar_app`` substrate.
    handler = OperatorLoopHandler(layout=layout, config=config)
    bundle = build_exemplar_app(
        manifest_path=layout.active_yaml,
        handler=handler,
        enable_elevation=enable_elevation,
    )

    # IPC token + server.
    token = generate_token()
    write_token(layout.ipc_token, token)

    shutdown_event = asyncio.Event()
    ipc_server = IpcServer(
        token=token,
        inbound_queue=handler.inbound_queue,
        deliver_reply=handler.deliver_reply,
        status_provider=lambda: handler.status_snapshot(
            url=_read_url_safe(layout) or f"http://{host}:{port}",
            uptime_s=int(asyncio.get_event_loop().time() - ipc_server.start_time),
        ),
        shutdown_event=shutdown_event,
    )
    await ipc_server.start()
    layout.ipc_port.write_text(str(ipc_server.port), encoding="utf-8")

    # uvicorn config — disable signal handlers because we install our own
    # cooperatively, and explicitly bind the host/port the operator chose.
    uv_config = uvicorn.Config(
        app=bundle.app,
        host=host,
        port=port,
        log_level="info",
        lifespan="on",
    )
    uv_server = uvicorn.Server(uv_config)

    # We own signal handling — uvicorn's ``capture_signals`` would otherwise
    # install its own SIGTERM/SIGINT handlers when ``serve`` runs. Override
    # with a no-op context manager so our shutdown_event-flipping handlers
    # stay in charge.
    @contextlib.contextmanager
    def _no_capture_signals() -> Iterator[None]:
        yield

    uv_server.capture_signals = _no_capture_signals  # type: ignore[method-assign]

    # Install our own SIGTERM / SIGINT handlers that flip the shutdown event.
    loop = asyncio.get_running_loop()
    if sys.platform != "win32":
        for sig in (signal.SIGTERM, signal.SIGINT):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, shutdown_event.set)

    # Write PID + URL once we have them.
    layout.server_pid.write_text(f"{os.getpid()}\n", encoding="utf-8")
    layout.server_url.write_text(f"http://{host}:{port}\n", encoding="utf-8")

    serve_task = asyncio.create_task(uv_server.serve())
    ipc_task = asyncio.create_task(ipc_server.serve_forever())
    shutdown_task = asyncio.create_task(shutdown_event.wait())
    try:
        done, _pending = await asyncio.wait(
            {serve_task, ipc_task, shutdown_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        # If shutdown fired first, ask uvicorn to stop and let the IPC drain.
        if shutdown_task in done or shutdown_event.is_set():
            uv_server.should_exit = True
        # Otherwise, propagate any task exception.
        for t in done:
            if t is shutdown_task:
                continue
            exc = t.exception()
            if exc is not None:
                raise exc
    finally:
        shutdown_event.set()
        uv_server.should_exit = True
        for t in (serve_task, ipc_task, shutdown_task):
            t.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await t
        await ipc_server.stop()
        _cleanup_runtime_files(layout)
    return 0


def _read_url_safe(layout: StateDirLayout) -> str | None:
    if not layout.server_url.exists():
        return None
    try:
        return layout.server_url.read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def _cleanup_runtime_files(layout: StateDirLayout) -> None:
    """Remove the per-daemon-lifetime files. Idempotent."""
    for path in (
        layout.server_pid,
        layout.server_url,
        layout.ipc_port,
        layout.ipc_token,
    ):
        with contextlib.suppress(OSError):
            path.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    """Entry point invoked by ``python -m p3394.operator.daemon_entry``."""
    args = _parse_args(argv)
    layout = _resolve_layout(args.state_dir)
    if not layout.active_yaml.exists():
        print(
            f"Operator-loop daemon: no active manifest at {layout.active_yaml}. "
            "Use 'fone manifest load <path>' first.",
            file=sys.stderr,
        )
        return 1
    return asyncio.run(
        run_daemon(
            layout,
            host=args.host,
            port=args.port,
            enable_elevation=args.enable_elevation,
        )
    )


if __name__ == "__main__":  # pragma: no cover — module entry-point glue.
    sys.exit(main())
