"""Commit each finished report in a single filesystem operation."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TextIO


@contextmanager
def report_stream(path: Path) -> Iterator[TextIO]:
    """Keep the previous output intact until writing and flushing succeed."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with NamedTemporaryFile("w", dir=path.parent, encoding="utf-8", prefix=".report-", suffix=".tmp",
                                delete=False) as stream:
            temporary = Path(stream.name)
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        # Windows requires the handle to be closed before replacement.
        temporary.replace(path)
    except BaseException:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        raise


def write_report(path: Path, text: str) -> Path:
    with report_stream(path) as output:
        output.write(text)
    return Path(path)
