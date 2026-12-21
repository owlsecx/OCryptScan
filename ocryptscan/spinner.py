from __future__ import annotations

import sys
import time

from .colours import C, color, no_color

class Spinner:
    """Minimal braille spinner used while long scans run (TTY only)."""
    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label: str = "working") -> None:
        self.label = label
        self.i = 0
        self.t0 = time.time()
        self.last = 0.0

    def tick(self, extra: str = "") -> None:
        if no_color():
            return
        now = time.time()
        if now - self.last < 0.08:
            return
        self.last = now
        fr = self.FRAMES[self.i % len(self.FRAMES)]
        self.i += 1
        elapsed = now - self.t0
        msg = self.label + " " + format(elapsed, "4.1f") + "s " + extra
        sys.stdout.write("\r  " + color(fr, C.CYAN) + " " + color(msg[:60].ljust(60), C.DIM))
        sys.stdout.flush()

    def done(self) -> None:
        if not no_color():
            sys.stdout.write("\r" + " " * 72 + "\r")
            sys.stdout.flush()
