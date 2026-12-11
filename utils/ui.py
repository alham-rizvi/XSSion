"""Monochrome pixel-art branding and terminal-only scan progress."""

import sys
import threading


_PIXEL_FONT = {
    "X": (
        "10001", "01010", "00100", "00100", "00100", "01010", "10001",
    ),
    "S": (
        "01111", "10000", "10000", "01110", "00001", "00001", "11110",
    ),
    "I": (
        "11111", "00100", "00100", "00100", "00100", "00100", "11111",
    ),
    "O": (
        "01110", "10001", "10001", "10001", "10001", "10001", "01110",
    ),
    "N": (
        "10001", "11001", "10101", "10011", "10001", "10001", "10001",
    ),
}

_PROGRESS_FRAMES = ("[#....]", "[.#...]", "[..#..]", "[...#.]", "[....#]", "[...#.]", "[..#..]", "[.#...]")


def pixel_wordmark(text="XSSION"):
    """Render a short uppercase word using a compact 5-by-7 pixel font."""
    letters = []
    for char in text.upper():
        if char == " ":
            letters.append(tuple("00000" for _ in range(7)))
        elif char in _PIXEL_FONT:
            letters.append(_PIXEL_FONT[char])
        else:
            raise ValueError("pixel wordmark supports only X, S, I, O, N, and spaces")

    rows = []
    for row_index in range(7):
        rendered = []
        for glyph in letters:
            rendered.append("".join("██" if pixel == "1" else "  "
                                     for pixel in glyph[row_index]))
        rows.append("  ".join(rendered).rstrip())
    return rows


class PixelProgress:
    """Show a monochrome animated progress symbol on interactive terminals only."""

    def __init__(self, total, label="scanning", stream=None, enabled=None,
                 interval=0.12):
        self.total = max(0, int(total))
        self.label = str(label)
        self.stream = stream or sys.stderr
        self.interval = max(0.03, float(interval))
        if enabled is None:
            is_tty = getattr(self.stream, "isatty", None)
            enabled = bool(is_tty and is_tty())
        self.enabled = bool(enabled) and self.total > 0
        self._completed = 0
        self._frame = 0
        self._last_width = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._started = False

    def start(self):
        if not self.enabled or self._started:
            return
        self._started = True
        self._draw()
        self._thread = threading.Thread(target=self._animate, name="xssion-progress",
                                        daemon=True)
        self._thread.start()

    def update(self, completed=None):
        """Advance the completed-work count, capped at the planned total."""
        with self._lock:
            if completed is None:
                self._completed = min(self.total, self._completed + 1)
            else:
                self._completed = max(0, min(self.total, int(completed)))

    def _line(self, frame, done, suffix=None):
        if suffix:
            status = suffix
        else:
            status = f"{self.label} {done}/{self.total}"
        return f"{frame} XSSion {status}"

    def _write_line(self, line, newline=False):
        padding = " " * max(0, self._last_width - len(line))
        self.stream.write("\r" + line + padding)
        self.stream.flush()
        self._last_width = len(line)
        if newline:
            self.stream.write("\n")
            self.stream.flush()

    def _draw(self):
        with self._lock:
            done = self._completed
            frame = _PROGRESS_FRAMES[self._frame % len(_PROGRESS_FRAMES)]
            self._frame += 1
        self._write_line(self._line(frame, done))

    def _animate(self):
        while not self._stop.wait(self.interval):
            self._draw()

    def finish(self, suffix="complete"):
        if not self.enabled or not self._started:
            return
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        with self._lock:
            done = self._completed
        frame = "[#####]" if done >= self.total else "[##...]"
        self._write_line(self._line(frame, done, f"{suffix} {done}/{self.total}"),
                         newline=True)
        self._started = False
