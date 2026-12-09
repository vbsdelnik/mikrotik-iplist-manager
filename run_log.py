"""Per-command execution logs and terminal progress."""

from contextlib import suppress
from datetime import datetime
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
from time import monotonic


class RunLog:
    def __init__(self, command=None, directory=None):
        self.command = command
        self.directory = directory
        self.file = None
        self.path = None
        self.password = ""
        self.interactive = command is not None and sys.stderr.isatty()
        self.status = 0
        self.phase = None
        self.total = None
        self.completed = 0
        self.line_width = 0

    def __enter__(self):
        self.started = monotonic()
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().astimezone().strftime("%Y-%m-%d_%H-%M-%S")
            self.file = NamedTemporaryFile(
                dir=self.directory, prefix=f"{stamp}_{self.command}_", suffix=".log",
                mode="w", encoding="utf-8", delete=False, buffering=1,
            )
            self.path = Path(self.file.name)
        except OSError as error:
            print(f"Warning: could not open run log: {error}", file=sys.stderr)
        self.note(f"Command: {self.command}")
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None and not self.status:
            self.fail(f"Unexpected {exc_type.__name__}", status=1)
        self.finish_phase()
        self.note(f"Finished with exit code {self.status} in {monotonic() - self.started:.2f}s")
        if self.file is not None:
            with suppress(OSError):
                self.file.close()
        if self.path is not None and (self.interactive or self.status):
            print(f"Run log: {self.path}", file=sys.stderr)

    def note(self, message, *, level="INFO"):
        if self.file is None:
            return
        text = str(message)
        if self.password:
            text = text.replace(self.password, "[redacted]")
        text = text.replace("\r", r"\r").replace("\n", r"\n")
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        try:
            print(f"{stamp} {level} {text}", file=self.file, flush=True)
        except OSError:
            with suppress(OSError):
                self.file.close()
            self.file = None
            print(f"Warning: could not write run log: {self.path}", file=sys.stderr)

    def stage(self, name, *, total=None):
        self.finish_phase()
        self.phase = name
        self.total = total
        self.completed = 0
        self.phase_started = monotonic()
        self.last_display = self.last_checkpoint = self.phase_started
        self.checkpoint_count = 0
        self.note(f"Started: {name}" + (f" ({total:,} entries)" if total is not None else ""))
        if self.interactive:
            if total is None:
                print(f"{name}...", file=sys.stderr, flush=True)
            else:
                self.render_progress(self.phase_started)

    def progress(self, completed):
        self.completed = completed
        now = monotonic()
        if self.interactive and (now - self.last_display >= 0.25 or completed == self.total):
            self.render_progress(now)
            self.last_display = now
        if completed - self.checkpoint_count >= 100 or now - self.last_checkpoint >= 10:
            self.note(self.progress_text(now))
            self.checkpoint_count = completed
            self.last_checkpoint = now

    def progress_text(self, now):
        elapsed = now - self.phase_started
        return (
            f"{self.phase}: {self.completed:,}/{self.total:,} "
            f"({self.completed / self.total:.0%}) - {elapsed:.1f}s"
        )

    def render_progress(self, now):
        width = 20
        filled = width * self.completed // self.total
        bar = "#" * filled + "-" * (width - filled)
        line = f"[{bar}] {self.progress_text(now)}"
        print("\r" + line.ljust(self.line_width), end="", file=sys.stderr, flush=True)
        self.line_width = len(line)

    def finish_phase(self, *, failed=False):
        if self.phase is None:
            return
        now = monotonic()
        if self.line_width:
            self.render_progress(now)
            print(file=sys.stderr, flush=True)
            self.line_width = 0
        details = f" ({self.completed:,}/{self.total:,})" if self.total is not None else ""
        outcome = "Stopped" if failed else "Finished"
        self.note(f"{outcome}: {self.phase}{details} in {now - self.phase_started:.2f}s")
        self.phase = None

    def fail(self, message, *, status=1):
        self.finish_phase(failed=True)
        self.status = status
        self.note(message, level="ERROR")
