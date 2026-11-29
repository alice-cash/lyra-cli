"""Terminal transcript viewer. The parent process verifies and exports the selection."""
import bisect
import curses
import json
from pathlib import Path
import sys
import time


def view(screen, raw, timing):
    transcript = raw.decode("utf-8", errors="surrogateescape")
    offsets = [0]
    lines = [0]
    for index, character in enumerate(transcript):
        offsets.append(offsets[-1] + len(character.encode("utf-8", errors="surrogateescape")))
        if character == "\n":
            lines.append(index + 1)

    events = []
    if timing.is_file():
        end = 0
        with timing.open() as stream:
            next(stream)
            for line in stream:
                elapsed, kind, *args = line.split()
                if kind == "o":
                    end += int(args[0])
                    events.append((int(elapsed), bisect.bisect_left(offsets, end)))

    def draw(y, x, value, style=0):
        try:
            screen.addstr(y, x, value, style)
        except curses.error:
            pass

    cursor = 0
    anchor = None
    selecting = False
    selections = []
    started = None
    position = 0.0
    event = 0
    screen.keypad(True)
    while True:
        height, width = screen.getmaxyx()
        if started is not None:
            position = (time.monotonic() - started) * 1000
            while event < len(events) and events[event][0] <= position:
                cursor = events[event][1]
                event += 1
            if event == len(events):
                started = None
        row = bisect.bisect_right(lines, cursor) - 1
        column = cursor - lines[row]
        page = max(1, height - 2)
        top = max(0, row - page // 2)
        left = max(0, column - max(1, width // 2))
        low, high = sorted((cursor, anchor if anchor is not None else cursor))
        highlights = [(a, b) for a, b in selections] + [(low, high)]
        screen.erase()
        for y, line in enumerate(range(top, min(len(lines), top + page))):
            end = lines[line + 1] - 1 if line + 1 < len(lines) else len(transcript)
            start = lines[line] + left
            draw(y, 0, "".join(c if c.isprintable() else "·" for c in transcript[start:min(end, start + width - 1)]))
            for first_char, last_char in highlights:
                first = max(start, first_char)
                last = min(end + 1, last_char, start + width - 1)
                if last > first:
                    screen.chgat(y, first - start, last - first, curses.A_REVERSE)
        status = ("Space: mark start" if anchor is None else "Space: confirm selection") if selecting else "Space: play/pause   R: redact"
        draw(height - 1, 0, f"{status}   Enter: export ({len(selections)})   U: undo   Q: quit"[:width - 1])
        try:
            screen.move(row - top, min(column - left, width - 1))
        except curses.error:
            pass
        screen.timeout(40 if started is not None else -1)
        key = screen.getch()
        if key == -1:
            continue
        if key in (ord("q"), ord("Q")):
            return None
        if key in (ord("u"), ord("U")) and selections:
            selections.pop()
        elif key in (10, 13, curses.KEY_ENTER) and selections:
            started = None
            screen.timeout(-1)
            screen.erase()
            draw(0, 0, f"Export {len(selections)} redactions? [y/N]")
            if screen.getch() not in (ord("y"), ord("Y")):
                continue
            screen.erase()
            draw(0, 0, "Reason (included in export):")
            screen.move(1, 0)
            curses.echo()
            try:
                reason = screen.getstr(1024).decode("utf-8", errors="replace").strip()
            finally:
                curses.noecho()
            if reason:
                return {"Ranges": [f"{offsets[a]}:{offsets[b] - offsets[a]}" for a, b in selections],
                        "Reason": reason}
        elif key == 27:
            selecting, anchor, started = False, None, None
        elif key in (ord("r"), ord("R")):
            selecting, anchor, started = True, None, None
        elif key == ord(" "):
            if selecting:
                if anchor is None:
                    anchor = cursor
                elif high > low:
                    screen.timeout(-1)
                    screen.move(height - 1, 0)
                    screen.clrtoeol()
                    draw(height - 1, 0, f"Redact {offsets[high] - offsets[low]} bytes? [y/N]"[:width - 1])
                    if screen.getch() in (ord("y"), ord("Y")):
                        selections.append((low, high))
                        selecting = False
                    anchor = None
            elif started is not None:
                started = None
            elif events:
                if event == len(events):
                    event, cursor, position = 0, 0, 0.0
                started = time.monotonic() - position / 1000
        elif key in (curses.KEY_LEFT, curses.KEY_RIGHT, curses.KEY_HOME, curses.KEY_END,
                     curses.KEY_UP, curses.KEY_DOWN, curses.KEY_PPAGE, curses.KEY_NPAGE):
            started = None
            if key == curses.KEY_LEFT:
                cursor = max(0, cursor - 1)
            elif key == curses.KEY_RIGHT:
                cursor = min(len(transcript), cursor + 1)
            elif key == curses.KEY_HOME:
                cursor = 0
            elif key == curses.KEY_END:
                cursor = len(transcript)
            else:
                step = {curses.KEY_UP: -1, curses.KEY_DOWN: 1, curses.KEY_PPAGE: -page, curses.KEY_NPAGE: page}[key]
                row = min(len(lines) - 1, max(0, row + step))
                end = lines[row + 1] - 1 if row + 1 < len(lines) else len(transcript)
                cursor = min(end, lines[row] + column)
            event = bisect.bisect_right(events, cursor, key=lambda item: item[1])
            position = events[event - 1][0] if event else 0.0


selection = curses.wrapper(view, Path(sys.argv[1]).read_bytes(), Path(sys.argv[2]))
if selection:
    Path(sys.argv[3]).write_text(json.dumps(selection), encoding="utf-8")
