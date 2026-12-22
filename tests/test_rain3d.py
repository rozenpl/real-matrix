"""Tests of the --3d renderer: it draws on a canvas, so no terminal is needed."""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import real_matrix as rm  # noqa: E402


class FakePoller:
    def __init__(self, snapshot=None, error=None):
        self.seq, self.snapshot, self.error = 1, snapshot, error

    def get(self):
        return self.seq, self.snapshot, self.error


class Screen:
    """The few escape sequences the renderer emits, applied to a grid."""

    def __init__(self, w, h):
        self.w = w
        self.cells = [(" ", None, None)] * (w * h)
        self.pos, self.fg, self.bg = 0, None, None

    def feed(self, data):
        for m in re.finditer(r"\x1b\[(\??)([0-9;]*)([A-Za-z])|([^\x1b])", data):
            if m.group(4):
                self.cells[self.pos] = (m.group(4), self.fg, self.bg)
                self.pos += 1
            elif m.group(3) == "H":
                y, x = map(int, m.group(2).split(";"))
                self.pos = (y - 1) * self.w + x - 1
            elif m.group(3) == "m":
                if m.group(2).startswith("38"):
                    self.fg = m.group(2)
                elif m.group(2).startswith("48"):
                    self.bg = m.group(2)


def scene(size=(100, 30), hosts=6, snapshot=True, extra=()):
    _, args = rm.parse_args(["--demo", "--3d", "--seed", "3", "--charset", "katakana"]
                            + list(extra))
    snap = rm.DemoSource(hosts, 3).fetch() if snapshot else None
    rain = rm.Rain3D(args, FakePoller(snap), size)
    rain.apply_snapshot()
    return rain


def play(rain, frames=40):
    for _ in range(frames):
        rain.step(0.05)
        rain.draw_hud()
        rain.canvas.flush()


class Rain3DTest(unittest.TestCase):
    def test_diff_reproduces_the_canvas(self):
        rain = scene()
        screen = Screen(rain.w, rain.h)
        for i in range(120):
            if i == 60:
                rain.key("t")
            rain.step(0.05)
            rain.draw_hud()
            cv = rain.canvas
            screen.feed(cv.flush())
        for i, (c, f, b) in enumerate(screen.cells):
            self.assertEqual(c, cv.ch[i])
            self.assertEqual(b, cv.code(cv.bg[i], 48))
            if c != " ":
                self.assertEqual(f, cv.code(cv.fg[i], 38))

    def test_every_cell_is_one_character(self):
        rain = scene()
        rain.key("t")
        play(rain)
        self.assertEqual(len(rain.canvas.ch), rain.w * rain.h)
        self.assertEqual({len(c) for c in rain.canvas.ch}, {1})

    def test_odd_sizes_and_charsets(self):
        for size in ((11, 4), (20, 60), (40, 10), (260, 70)):
            for charset in ("ascii", "binary"):
                rain = scene(size, hosts=30, extra=("--charset", charset, "--colors", "256"))
                rain.key("t")
                rain.key("n")
                play(rain, 12)

    def test_without_data(self):
        rain = scene(snapshot=False)
        rain.poller.seq, rain.poller.error = 2, "no route"
        rain.apply_snapshot()
        rain.key("t")
        play(rain)
        line = "".join(rain.canvas.ch[-rain.w:])
        self.assertIn("NO CARRIER: no route", line)

    def test_busy_host_gets_more_streams(self):
        rain = scene(hosts=2)
        idle, busy = rain.host_params
        for p, cpu in ((idle, 2.0), (busy, 95.0)):
            fresh = rm.HostParams(rm.Host("1", "x", cpu=cpu), rain.args.fps)
            p.speed = fresh.speed
        self.assertGreater(rain.wanted(busy), 2 * rain.wanted(idle))

    def test_problem_shows_solid_text_and_tint(self):
        rain = scene()
        rain.key("t")
        self.assertTrue(rain.holo["alarm"])
        self.assertIn("TEST problem", rain.holo["note"])
        self.assertIn(2, [p.style for p in rain.host_params])
        play(rain, 200)
        self.assertIsNone(rain.holo if rain.holo and rain.holo["alarm"] else None)

    def test_font(self):
        self.assertTrue(all(len(v) == 14 for v in rm.FONT_5X7.values()))
        self.assertEqual(len(rm.text_columns("AB")), 11)
        # Cyrillic names are drawn too: capital Ve looks like B
        self.assertEqual(rm.text_columns("\u0432"), rm.text_columns("B"))
        self.assertTrue(any(rm.text_columns("\u0436")))

    def test_quit_keys(self):
        rain = scene()
        self.assertFalse(rain.key("q"))
        self.assertTrue(rain.key("h"))


if __name__ == "__main__":
    unittest.main()
