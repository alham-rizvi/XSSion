"""Terminal wordmark, optional truecolor gradient, and scan progress."""

import os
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

_GRADIENT_STOPS = (
    (190, 85, 255),  # violet
    (76, 117, 255),  # electric blue
    (54, 220, 255),  # cyan
    (255, 78, 206),  # pink
)
_PROGRESS_FRAMES = (
    "[#....]", "[.#...]", "[..#..]", "[...#.]",
    "[....#]", "[...#.]", "[..#..]", "[.#...]",
)


def supports_color(stream=None):
    """Return whether a truecolor logo is appropriate for this output stream."""
    stream = stream or sys.stdout
    if "NO_COLOR" in os.environ or os.environ.get("TERM") == "dumb":
        return False
    is_tty = getattr(stream, "isatty", None)
    return bool(is_tty and is_tty())


def _gradient_rgb(position):
    scaled = max(0.0, min(1.0, position)) * (len(_GRADIENT_STOPS) - 1)
    left = int(scaled)
    right = min(left + 1, len(_GRADIENT_STOPS) - 1)
    fraction = scaled - left
    return tuple(
        round(_GRADIENT_STOPS[left][channel] * (1 - fraction)
              + _GRADIENT_STOPS[right][channel] * fraction)
        for channel in range(3)
    )


def pixel_wordmark(text="XSSION", color=False):
    """Render a short uppercase word using a compact 5-by-7 pixel font.

    When ``color`` is true, filled pixels receive a violet-to-blue-to-cyan-to-pink
    truecolor gradient. Empty cells remain unstyled so the terminal background shows.
    """
    letters = []
    for char in text.upper():
        if char == " ":
            letters.append(tuple("00000" for _ in range(7)))
        elif char in _PIXEL_FONT:
            letters.append(_PIXEL_FONT[char])
        else:
            raise ValueError("pixel wordmark supports only X, S, I, O, N, and spaces")

    pixel_width = len(letters) * 5 + max(0, len(letters) - 1)
    rows = []
    for row_index in range(7):
        rendered = []
        pixel_column = 0
        for letter_index, glyph in enumerate(letters):
            for pixel in glyph[row_index]:
                if pixel == "1" and color:
                    red, green, blue = _gradient_rgb(
                        pixel_column / max(1, pixel_width - 1),
                    )
                    rendered.append(f"\x1b[1;38;2;{red};{green};{blue}m██\x1b[0m")
                else:
                    rendered.append("██" if pixel == "1" else "  ")
                pixel_column += 1
            if letter_index < len(letters) - 1:
                rendered.append("  ")
                pixel_column += 1
        rows.append("".join(rendered).rstrip())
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
