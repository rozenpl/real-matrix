#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Real Matrix: "digital rain" in a terminal, driven by Zabbix.

Every monitored host owns a band of screen columns:

* CPU load      -> how many streams fall in the band and how fast;
* network load  -> how long the streams are;
* open problems -> the band is tinted with the severity colour;
* a NEW problem -> the screen glitches for a moment and the problem
                   is shown in the status line.

Now and then a stream "decodes" and spells the host name and its load.

Only the Python 3.8+ standard library is used. Run with --demo to see it
without a Zabbix server, or with --check to test the connection.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import locale
import math
import os
import random
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

__version__ = "0.2.0"

SEVERITY_NAMES = ["not classified", "information", "warning", "average", "high", "disaster"]
SEVERITY_SHORT = ["N", "I", "W", "A", "H", "D"]

# Percent CPU utilisation: Linux/Windows agent "system.cpu.util" and SNMP
# templates "system.cpu.util[hrProcessorLoad.N]"; per-mode keys such as
# "system.cpu.util[,user]" are skipped because of the comma.
DEFAULT_CPU_KEY = r"^system\.cpu\.util(\[[^,\]]*\])?$"
# Interface traffic with a single parameter: net.if.in["eth0"],
# net.if.out[ifHCOutOctets.3]; errors/drops (second parameter) are skipped.
DEFAULT_NET_KEY = r"^net\.if\.(in|out)\[[^,\]]+\]$"


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class Host:
    hostid: str
    name: str
    cpu: Optional[float] = None      # percent, 0..100; None = no fresh data
    net: Optional[float] = None      # bits per second, in + out
    severity: int = -1               # highest open problem, -1 = none
    problems: int = 0


@dataclass
class ProblemEvent:
    host: str
    severity: int
    description: str


@dataclass
class Snapshot:
    source: str
    hosts: List[Host]
    new_problems: List[ProblemEvent] = field(default_factory=list)
    fetched_at: float = field(default_factory=time.time)


# --------------------------------------------------------------------------
# Zabbix API
# --------------------------------------------------------------------------

class ZabbixError(Exception):
    pass


class ZabbixClient:
    """Minimal JSON-RPC client using an API token (Zabbix 5.4+)."""

    def __init__(self, url: str, token: str, verify: bool = True,
                 ca_file: Optional[str] = None, timeout: float = 10.0):
        if not url.endswith(".php"):
            url = url.rstrip("/") + "/api_jsonrpc.php"
        self.url = url
        self._token = token
        self.timeout = timeout
        self.version: Optional[str] = None
        self._legacy_auth = False
        self._id = 0
        if not verify:
            self._ssl = ssl._create_unverified_context()
        else:
            self._ssl = ssl.create_default_context(cafile=ca_file)

    def call(self, method: str, params, auth: bool = True):
        self._id += 1
        body = {"jsonrpc": "2.0", "method": method, "params": params, "id": self._id}
        headers = {
            "Content-Type": "application/json-rpc",
            "User-Agent": "real-matrix/" + __version__,
        }
        if auth:
            if self._legacy_auth:
                body["auth"] = self._token
            else:
                headers["Authorization"] = "Bearer " + self._token
        req = urllib.request.Request(self.url, json.dumps(body).encode(), headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl) as resp:
                data = json.load(resp)
        except urllib.error.HTTPError as e:
            raise ZabbixError("HTTP %s from %s" % (e.code, self.url)) from None
        except urllib.error.URLError as e:
            hint = ""
            if isinstance(e.reason, ssl.SSLError):
                hint = " (private CA: --ca-file; self-signed: --insecure)"
            raise ZabbixError("cannot reach %s: %s%s" % (self.url, e.reason, hint)) from None
        except (OSError, ValueError) as e:
            raise ZabbixError("%s: %s" % (self.url, e)) from None
        if not isinstance(data, dict):
            raise ZabbixError("unexpected answer from %s" % self.url)
        if "error" in data:
            err = data["error"]
            raise ZabbixError("%s: %s" % (method, err.get("data") or err.get("message")))
        return data.get("result")

    def connect(self) -> str:
        self.version = str(self.call("apiinfo.version", {}, auth=False))
        nums = [int(x) for x in re.findall(r"\d+", self.version)[:2]] + [0, 0]
        # The Authorization header appeared in 6.4; before that the token
        # goes into the "auth" field of the request body.
        self._legacy_auth = (nums[0], nums[1]) < (6, 4)
        return self.version


def literal_prefix(regex: str) -> str:
    """Leading literal part of a regex: narrows item.get on the server side."""
    out = []
    i = 1 if regex.startswith("^") else 0
    while i < len(regex):
        ch = regex[i]
        if ch == "\\" and i + 1 < len(regex) and not regex[i + 1].isalnum():
            out.append(regex[i + 1])
            i += 2
            continue
        if ch in ".^$*+?{}[]|()\\":
            break
        out.append(ch)
        i += 1
    # A quantifier after the last literal makes that literal optional.
    if i < len(regex) and regex[i] in "*?{" and out:
        out.pop()
    return "".join(out)


class ZabbixSource:
    def __init__(self, client: ZabbixClient, groups: List[str], min_severity: int = 2,
                 cpu_key: str = DEFAULT_CPU_KEY, net_key: str = DEFAULT_NET_KEY,
                 stale: float = 900.0):
        self.client = client
        self.groups = groups
        self.min_severity = min_severity
        self.cpu_re = re.compile(cpu_key)
        self.net_re = re.compile(net_key)
        self.cpu_prefix = literal_prefix(cpu_key)
        self.net_prefix = literal_prefix(net_key)
        self.stale = stale
        self._seen: Optional[set] = None   # trigger ids already reported

    def label(self) -> str:
        return "Zabbix %s" % (self.client.version or "?")

    def _item_values(self, hostids: List[str], prefix: str, key_re, now: float
                     ) -> Dict[str, List[float]]:
        params = {
            "output": ["hostid", "key_", "lastvalue", "lastclock"],
            "hostids": hostids,
            "monitored": True,
            "filter": {"value_type": [0, 3]},   # numeric float / unsigned
        }
        if prefix:
            params["search"] = {"key_": prefix}
            params["startSearch"] = True
        values: Dict[str, List[float]] = {}
        for item in self.client.call("item.get", params) or []:
            if not key_re.search(item.get("key_", "")):
                continue
            clock = int(item.get("lastclock") or 0)
            # lastclock 0 means "never collected": lastvalue is then a fake 0.
            if clock == 0 or now - clock > self.stale:
                continue
            try:
                value = float(item.get("lastvalue"))
            except (TypeError, ValueError):
                continue
            values.setdefault(item["hostid"], []).append(value)
        return values

    def fetch(self) -> Snapshot:
        if self.client.version is None:
            self.client.connect()
        params = {"output": ["hostid", "name"], "monitored_hosts": True}
        if self.groups:
            found = self.client.call("hostgroup.get", {
                "output": ["groupid", "name"], "filter": {"name": self.groups}}) or []
            missing = set(self.groups) - {g["name"] for g in found}
            if missing:
                raise ZabbixError("host group not found: " + ", ".join(sorted(missing)))
            params["groupids"] = [g["groupid"] for g in found]
        hosts = {h["hostid"]: Host(h["hostid"], h["name"])
                 for h in self.client.call("host.get", params) or []}
        if not hosts:
            return Snapshot(self.label(), [])
        ids = list(hosts)
        now = time.time()

        for hostid, vals in self._item_values(ids, self.cpu_prefix, self.cpu_re, now).items():
            if hostid in hosts:
                hosts[hostid].cpu = max(0.0, min(100.0, sum(vals) / len(vals)))
        for hostid, vals in self._item_values(ids, self.net_prefix, self.net_re, now).items():
            if hostid in hosts:
                hosts[hostid].net = max(0.0, sum(vals))

        triggers = self.client.call("trigger.get", {
            "output": ["triggerid", "priority", "description"],
            "hostids": ids,
            "filter": {"value": 1},
            "monitored": True,
            "skipDependent": True,
            "min_severity": self.min_severity,
            "expandDescription": True,
            "selectHosts": ["hostid"],
        }) or []
        new: List[ProblemEvent] = []
        current = set()
        for trig in triggers:
            sev = int(trig.get("priority") or 0)
            current.add(trig["triggerid"])
            fresh = self._seen is not None and trig["triggerid"] not in self._seen
            for h in trig.get("hosts") or []:
                host = hosts.get(h.get("hostid"))
                if host is None:
                    continue
                host.problems += 1
                host.severity = max(host.severity, sev)
                if fresh:
                    new.append(ProblemEvent(host.name, sev, trig.get("description", "")))
        self._seen = current
        return Snapshot(self.label(), sorted(hosts.values(), key=lambda h: h.name.lower()), new)


# --------------------------------------------------------------------------
# Demo data
# --------------------------------------------------------------------------

DEMO_ROLES = ["web", "db", "cache", "mq", "app", "lb", "k8s", "backup", "mail", "dns", "vpn", "ci"]
DEMO_PROBLEMS = [
    "High CPU utilization", "Disk space is low", "Interface link down",
    "Service is not running", "Too many processes", "Certificate expires soon",
    "Replication lag is too high", "Host has been restarted", "Memory is low",
]


class DemoSource:
    def __init__(self, count: int = 12, seed: Optional[int] = None):
        self.rng = random.Random(seed)
        self.hosts = []
        for i in range(count):
            name = "%s-%02d" % (DEMO_ROLES[i % len(DEMO_ROLES)], i // len(DEMO_ROLES) + 1)
            host = Host(str(i + 1), name)
            host.cpu = self.rng.uniform(3, 60)
            host.net = 10 ** self.rng.uniform(4, 8)
            self.hosts.append(host)
        self.active: Dict[str, List[Tuple[int, str]]] = {}

    def label(self) -> str:
        return "demo"

    def fetch(self) -> Snapshot:
        rng = self.rng
        new = []
        for h in self.hosts:
            cpu = h.cpu + rng.gauss(0, 9) + (25.0 - h.cpu) * 0.08
            if rng.random() < 0.05:
                cpu += rng.uniform(30, 70)            # a burst of work
            h.cpu = max(1.0, min(100.0, cpu))
            h.net = max(1e3, min(1e9, h.net * 10 ** rng.gauss(0, 0.25)))
            probs = self.active.setdefault(h.hostid, [])
            if probs and rng.random() < 0.2:
                probs.pop(0)
            if rng.random() < 0.03 or (h.cpu > 90 and not probs and rng.random() < 0.5):
                sev = rng.choice([2, 2, 2, 3, 3, 4, 5])
                desc = rng.choice(DEMO_PROBLEMS)
                probs.append((sev, desc))
                new.append(ProblemEvent(h.name, sev, desc))
            h.severity = max((s for s, _ in probs), default=-1)
            h.problems = len(probs)
        return Snapshot("demo", [dataclasses.replace(h) for h in self.hosts], new)


def anonymize(snap: Snapshot) -> Snapshot:
    """Replace host names with host-01, host-02... and hide problem texts."""
    names = {h.name: "host-%02d" % (i + 1) for i, h in enumerate(snap.hosts)}
    hosts = [dataclasses.replace(h, name=names[h.name]) for h in snap.hosts]
    new = [ProblemEvent(names.get(p.host, "host"), p.severity,
                        SEVERITY_NAMES[p.severity] + " problem") for p in snap.new_problems]
    return Snapshot(snap.source, hosts, new, snap.fetched_at)


class Poller(threading.Thread):
    """Fetches a snapshot every `interval` seconds in the background."""

    def __init__(self, source, interval: float, hide_names: bool = False):
        super().__init__(daemon=True)
        self.source = source
        self.interval = interval
        self.hide_names = hide_names
        self.lock = threading.Lock()
        self.snapshot: Optional[Snapshot] = None
        self.error: Optional[str] = None
        self.seq = 0
        self._stop = threading.Event()

    def run(self):
        while not self._stop.is_set():
            try:
                snap = self.source.fetch()
                if self.hide_names:
                    snap = anonymize(snap)
                with self.lock:
                    self.snapshot = snap
                    self.error = None
                    self.seq += 1
            except Exception as e:  # keep raining whatever happens
                with self.lock:
                    self.error = str(e) or e.__class__.__name__
                    self.seq += 1
            self._stop.wait(self.interval)

    def stop(self):
        self._stop.set()

    def get(self):
        with self.lock:
            return self.seq, self.snapshot, self.error


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

CHARSETS = {
    "katakana": [chr(c) for c in range(0xFF66, 0xFF9E)] + list("0123456789:.=*+-<>|"),
    "ascii": list("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ@#$%&*+=<>?:."),
    "binary": list("01"),
    "hex": list("0123456789ABCDEF"),
}

# (body, dim) colour numbers for 256-colour and 8-colour terminals.
PALETTE_256 = {"ok": (40, 22), 0: (250, 240), 1: (39, 24), 2: (220, 136),
               3: (208, 130), 4: (196, 88), 5: (201, 90)}


class Drop:
    __slots__ = ("col", "y", "speed", "length", "fade", "style", "label", "cells", "head")

    def __init__(self, col, speed, length, style, label=None):
        self.col = col
        self.y = -1.0
        self.speed = speed
        self.length = length
        self.fade = max(2, int(length * 0.6))
        self.style = style        # key of Rain.styles
        self.label = label        # text to spell, or None for random glyphs
        self.cells: Dict[int, str] = {}
        self.head = -1


class HostParams:
    __slots__ = ("hostid", "spawn", "speed", "length", "tint", "style", "label")

    def __init__(self, host: Optional[Host], fps: float):
        self.hostid = None if host is None else host.hostid
        k = 20.0 / fps                    # tuned at 20 fps
        if host is None or host.cpu is None:
            act = 0.08
        else:
            act = host.cpu / 100.0
        self.spawn = (0.004 + 0.07 * act ** 0.8) * k
        self.speed = (0.25 + 0.85 * act) * k
        if host is None or host.net is None:
            self.length = 9.0
        else:
            self.length = 5.0 + 2.2 * math.log10(1.0 + host.net / 1000.0)
        sev = -1 if host is None else host.severity
        self.style = "ok" if sev < 0 else sev
        self.tint = 0.0 if sev < 0 else min(0.95, 0.55 + 0.1 * host.problems)
        self.label = None
        if host is not None:
            parts = [host.name]
            if host.cpu is not None:
                parts.append("%d%%" % round(host.cpu))
            if host.problems:
                parts.append("!%d" % host.problems)
            self.label = " ".join(parts)


class RainBase:
    """What both renderers share: poll results, test problems, status text."""

    KEYS = " q quit  n names  t test  h hud  l labels  space pause "

    def __init__(self, args, poller: "Poller"):
        self.args = args
        self.poller = poller
        self.rng = random.Random(args.seed)
        self.hud = not args.no_hud
        self.labels = not args.no_labels
        self.paused = False
        self.seq = -1
        self.snapshot: Optional[Snapshot] = None
        self.error: Optional[str] = None
        self.message: Optional[Tuple[str, int, float]] = None   # text, severity, until
        self.host_params: List[HostParams] = []
        self.test_severity = 1                 # key t cycles 2..5
        self.test_tint: Dict[str, Tuple[int, float]] = {}

    def layout(self):
        raise NotImplementedError

    def on_problem(self, worst: ProblemEvent):
        raise NotImplementedError

    def apply_snapshot(self):
        seq, snap, err = self.poller.get()
        if seq == self.seq:
            return
        self.seq = seq
        self.error = err
        if snap is None or snap is self.snapshot:
            return
        old = self.snapshot
        self.snapshot = snap
        if old is None or [h.hostid for h in old.hosts] != [h.hostid for h in snap.hosts]:
            self.layout()
        else:
            # same hosts: refresh the parameters in place, keep the bands
            fps = self.args.fps
            hosts = {h.hostid: h for h in snap.hosts}
            for p in self.host_params:
                if p.hostid in hosts:
                    fresh = HostParams(hosts[p.hostid], fps)
                    for slot in HostParams.__slots__:
                        setattr(p, slot, getattr(fresh, slot))
        self.apply_test_tint()
        if snap.new_problems:
            self.announce(snap.new_problems)

    def announce(self, events: List[ProblemEvent]):
        worst = max(events, key=lambda e: e.severity)
        text = "NEW %s: %s: %s" % (SEVERITY_NAMES[worst.severity].upper(),
                                    worst.host, worst.description)
        if len(events) > 1:
            text += "  (+%d more)" % (len(events) - 1)
        self.message = (text, worst.severity, time.monotonic() + 30)
        self.on_problem(worst)

    def test_problem(self):
        """Key t: a fake problem shown locally; nothing is sent to Zabbix."""
        self.test_severity = 2 if self.test_severity >= 5 else self.test_severity + 1
        sev = self.test_severity
        names = {h.hostid: h.name for h in self.snapshot.hosts} if self.snapshot else {}
        candidates = [p for p in self.host_params if p.hostid in names]
        if candidates:
            p = self.rng.choice(candidates)
            host = names[p.hostid]
            self.test_tint[p.hostid] = (sev, time.monotonic() + 30)
            self.apply_test_tint()
        else:
            host = "test-host"
        self.announce([ProblemEvent(host, sev, "TEST problem (local only, not in Zabbix)")])

    def apply_test_tint(self):
        now = time.monotonic()
        self.test_tint = {k: v for k, v in self.test_tint.items() if v[1] > now}
        for p in self.host_params:
            if p.hostid in self.test_tint:
                sev = self.test_tint[p.hostid][0]
                if p.style == "ok" or sev > p.style:
                    p.style = sev
                p.tint = max(p.tint, 0.8)

    def status(self, width: int) -> Tuple[str, object]:
        """Status line text and its style: "ok", "error" or a severity."""
        snap = self.snapshot
        style: object = "ok"
        if self.error:
            text = " NO CARRIER: %s " % self.error
            style = "error"
        elif snap is None:
            text = " connecting... "
        else:
            hosts = snap.hosts
            cpus = [h.cpu for h in hosts if h.cpu is not None]
            counts = [0] * 6
            for h in hosts:
                if h.severity >= 0:
                    counts[h.severity] += 1
            sev = " ".join("%s:%d" % (SEVERITY_SHORT[i], counts[i])
                           for i in range(5, -1, -1) if counts[i])
            text = " %s | hosts %d | cpu avg %s | hosts with problems %d%s | %ds ago " % (
                snap.source, len(hosts),
                "%d%%" % round(sum(cpus) / len(cpus)) if cpus else "n/a",
                sum(counts), " (%s)" % sev if sev else "", time.time() - snap.fetched_at)
        keys = self.KEYS
        if self.message and time.monotonic() < self.message[2] and snap is not None \
                and not self.error:
            text = " %s |%s" % (self.message[0], text)
            style = self.message[1]
            keys = ""
        if self.paused:
            keys = " PAUSED " + keys
        line = text[:max(0, width - len(keys))]
        if width > len(keys):
            line = line + " " * (width - len(line) - len(keys)) + keys
        return line[:width], style


class Rain(RainBase):
    def __init__(self, scr, curses, args, poller: Poller):
        super().__init__(args, poller)
        self.scr = scr
        self.c = curses
        self.glyphs = CHARSETS[args.charset]
        self.glitch_frames = 0
        self.glitch_style: object = 4
        self.glitch_cells: List[Tuple[int, int]] = []
        self.banner: Optional[tuple] = None    # row, x, text, attr, until
        self.setup_colors()
        self.resize()

    # -- colours -----------------------------------------------------------

    def setup_colors(self):
        c = self.c
        self.styles: Dict[object, Tuple[int, int]] = {}
        bold = c.A_BOLD
        if not c.has_colors():
            for key in ["ok", "label", 0, 1, 2, 3, 4, 5]:
                self.styles[key] = (bold if key != "ok" else 0, c.A_DIM)
            self.head_attr = bold
            self.hud_attr = c.A_REVERSE
            self.err_attr = c.A_REVERSE | bold
            return
        c.start_color()
        bg = c.COLOR_BLACK
        if self.args.transparent:
            try:
                c.use_default_colors()
                bg = -1
            except c.error:
                pass
        pair = [0]

        def mk(fg, attr=0):
            pair[0] += 1
            c.init_pair(pair[0], fg, bg)
            return c.color_pair(pair[0]) | attr

        if c.COLORS >= 256:
            for key, (body, dim) in PALETTE_256.items():
                self.styles[key] = (mk(body), mk(dim))
            self.styles["label"] = (mk(231, bold), mk(120, bold))
            self.head_attr = mk(231, bold)
        else:
            basic = {"ok": c.COLOR_GREEN, 0: c.COLOR_WHITE, 1: c.COLOR_CYAN, 2: c.COLOR_YELLOW,
                     3: c.COLOR_YELLOW, 4: c.COLOR_RED, 5: c.COLOR_MAGENTA}
            for key, fg in basic.items():
                self.styles[key] = (mk(fg, bold if key == 3 else 0), mk(fg, c.A_DIM))
            self.styles["label"] = (mk(c.COLOR_WHITE, bold), mk(c.COLOR_GREEN, bold))
            self.head_attr = mk(c.COLOR_WHITE, bold)
        pair[0] += 1
        c.init_pair(pair[0], c.COLOR_BLACK, c.COLOR_GREEN)
        self.hud_attr = c.color_pair(pair[0])
        pair[0] += 1
        c.init_pair(pair[0], c.COLOR_WHITE, c.COLOR_RED)
        self.err_attr = c.color_pair(pair[0]) | bold
        if bg == c.COLOR_BLACK:
            self.scr.bkgd(" ", self.styles["ok"][0])

    # -- layout ------------------------------------------------------------

    def resize(self):
        self.h, self.w = self.scr.getmaxyx()
        self.scr.erase()
        self.rows = max(1, self.h - (1 if self.hud else 0))
        self.cols = list(range(0, max(1, self.w - 1), self.args.spacing))
        self.drops: List[Drop] = []
        self.col_top: Dict[int, Drop] = {}
        self.col_count: Dict[int, int] = {}
        self.label_cols: Dict[int, int] = {}
        self.glitch_cells = []
        self.banner = None
        self.layout()

    def layout(self):
        """Give every host a contiguous band of columns."""
        fps = self.args.fps
        hosts = list(self.snapshot.hosts) if self.snapshot else []
        if len(hosts) > len(self.cols):          # keep the most interesting ones
            hosts.sort(key=lambda h: (h.severity, h.cpu or 0), reverse=True)
            hosts = sorted(hosts[:len(self.cols)], key=lambda h: h.name.lower())
        self.host_params = [HostParams(h, fps) for h in hosts] or [HostParams(None, fps)]
        n = len(self.host_params)
        ncols = len(self.cols)
        self.col_params = [self.host_params[i * n // ncols] for i in range(ncols)]
        self.band = {}                           # params -> its columns
        for x, p in zip(self.cols, self.col_params):
            self.band.setdefault(id(p), []).append(x)
        now = time.monotonic()
        every = self.args.label_every
        self.next_label = {id(p): now + self.rng.uniform(0.05, 0.6) * every
                           for p in self.host_params if p.label}

    # -- drawing primitives -------------------------------------------------

    def put(self, y, x, ch, attr=0):
        try:
            self.scr.addstr(y, x, ch, attr)
        except self.c.error:
            pass  # bottom-right cell or a width mismatch: not worth dying for

    def glyph(self):
        return self.rng.choice(self.glyphs)

    # -- animation ---------------------------------------------------------

    def spawn(self, x, p: HostParams, label=None):
        rng = self.rng
        if label:
            speed = 0.3 * 20.0 / self.args.fps     # slow enough to read
            below = self.col_top.get(x)
            if below is not None:                  # never catch up with it
                speed = min(speed, below.speed * 0.95)
            # the name is spelled from the top row and erased when the head is
            # `length` rows further: it stays whole for about four seconds
            length = len(label) + int(4.0 * speed * self.args.fps)
            style = "label" if p.style == "ok" else p.style
        else:
            speed = max(0.08, p.speed * rng.uniform(0.7, 1.3))
            length = max(3, int(p.length * rng.uniform(0.6, 1.4)))
            style = p.style if rng.random() < p.tint else "ok"
        d = Drop(x, speed, min(length, self.rows + len(label or "")), style, label)
        if label:
            d.fade = d.length          # a name does not fade before it is erased
            self.label_cols[x] = self.label_cols.get(x, 0) + 1
        self.drops.append(d)
        self.col_top[x] = d
        self.col_count[x] = self.col_count.get(x, 0) + 1

    def step_drop(self, d: Drop) -> bool:
        body, dim = self.styles[d.style]
        if d.label:
            body |= self.c.A_BOLD
        rows = self.rows
        d.y += d.speed
        new_head = int(d.y)
        for r in range(d.head + 1, new_head + 1):
            if r < rows:
                if d.label is None:
                    ch = self.glyph()
                elif r < len(d.label):
                    ch = d.label[r]
                else:
                    ch = None
                if ch is not None:
                    d.cells[r] = ch
                    self.put(r, d.col, ch, self.head_attr)
            prev = r - 1
            if prev in d.cells and prev < rows:
                self.put(prev, d.col, d.cells[prev], body)
            faded = r - d.fade
            if faded in d.cells:
                self.put(faded, d.col, d.cells[faded], dim)
            tail = r - d.length
            if tail in d.cells:
                self.put(tail, d.col, " ")
                del d.cells[tail]
        d.head = max(d.head, new_head)
        if d.label is None and d.cells and self.rng.random() < 0.1:
            r = self.rng.choice(list(d.cells))
            if r < d.head:
                ch = self.glyph()
                d.cells[r] = ch
                self.put(r, d.col, ch, body if r > d.head - d.fade else dim)
        return d.head - d.length < rows

    def on_problem(self, worst: ProblemEvent):
        self.glitch_frames = int(self.args.fps * 0.6)
        self.glitch_style = worst.severity
        self.show_banner("%s  %s" % (worst.host, worst.description), worst.severity)

    def show_banner(self, text, style):
        text = " %s " % text
        width = min(len(text), self.w - 2)
        if width < 6 or self.rows < 3:
            return
        row = self.rows // 2
        x = (self.w - width) // 2
        attr = self.styles[style][0] | self.c.A_REVERSE | self.c.A_BOLD
        self.banner = (row, x, text[:width], attr, time.monotonic() + 4.0)

    def step_glitch(self):
        if self.glitch_frames > 0:
            self.glitch_frames -= 1
            attr = self.styles[self.glitch_style][0] | self.c.A_REVERSE
            for _ in range(max(1, self.rows * len(self.cols) // 60)):
                y = self.rng.randrange(self.rows)
                x = self.rng.randrange(max(1, self.w - 1))
                self.put(y, x, self.glyph(), attr)
                self.glitch_cells.append((y, x))
        elif self.glitch_cells:
            for y, x in self.glitch_cells:
                self.put(y, x, " ")
            self.glitch_cells = []
        if self.banner:
            row, x, text, attr, until = self.banner
            if time.monotonic() > until:
                self.put(row, x, " " * len(text))
                self.banner = None
            else:   # redrawn every frame so the rain flows behind it
                self.put(row, x, text, attr)

    def step(self):
        rng = self.rng
        for x, p in zip(self.cols, self.col_params):
            if self.col_count.get(x, 0) >= 2 or self.label_cols.get(x):
                continue   # nothing may overtake a name and eat its letters
            top = self.col_top.get(x)
            if top is not None and top.head - top.length < 1:
                continue
            if rng.random() < p.spawn:
                self.spawn(x, p)
        if self.labels:
            now = time.monotonic()
            for p in self.host_params:
                due = self.next_label.get(id(p))
                if due is None or now < due:
                    continue
                if len(p.label) + 2 > self.rows:
                    self.next_label[id(p)] = now + self.args.label_every
                    continue
                # the name surfaces at a random height in the upper half;
                # leading blanks keep the rows above it empty
                start = rng.randrange(max(1, (self.rows - len(p.label)) // 2))
                text = " " * start + p.label
                # a column whose newest stream is already well below the
                # name: the name falls slower and never meets it
                need = len(text) + 2
                free = []
                for x in self.band.get(id(p), []):
                    top = self.col_top.get(x)
                    if self.label_cols.get(x) or self.col_count.get(x, 0) >= 2:
                        continue
                    if top is None or top.head - top.length > need:
                        free.append(x)
                if free:
                    self.spawn(rng.choice(free), p, label=text)
                    self.next_label[id(p)] = now + rng.uniform(0.6, 1.4) * self.args.label_every
                else:
                    self.next_label[id(p)] = now + 0.3     # try again shortly
        alive = []
        for d in self.drops:
            if self.step_drop(d):
                alive.append(d)
            else:
                if d.label:
                    self.label_cols[d.col] -= 1
                    if not self.label_cols[d.col]:
                        del self.label_cols[d.col]
                self.col_count[d.col] -= 1
                if self.col_top.get(d.col) is d:
                    del self.col_top[d.col]
        self.drops = alive
        self.step_glitch()

    # -- status line -------------------------------------------------------

    def draw_hud(self):
        if not self.hud:
            return
        line, style = self.status(self.w - 1)
        if style == "ok":
            attr = self.hud_attr
        elif style == "error":
            attr = self.err_attr
        else:
            attr = self.styles[style][0] | self.c.A_REVERSE
        self.put(self.h - 1, 0, line, attr)

    # -- main loop ---------------------------------------------------------

    def run(self):
        c = self.c
        frame = 1.0 / self.args.fps
        while True:
            start = time.monotonic()
            key = self.scr.getch()
            if key in (ord("q"), ord("Q"), 27):
                return
            if self.args.screensaver and key not in (-1, c.KEY_RESIZE):
                return
            if key == c.KEY_RESIZE:
                self.resize()
            elif key in (ord("h"), ord("H")):
                self.hud = not self.hud
                self.resize()
            elif key in (ord("l"), ord("L")):
                self.labels = not self.labels
            elif key in (ord("n"), ord("N")):
                self.labels = True
                now = time.monotonic()
                for k in self.next_label:
                    self.next_label[k] = now
            elif key in (ord("t"), ord("T")):
                self.test_problem()
            elif key == ord(" "):
                self.paused = not self.paused
            self.apply_snapshot()
            if not self.paused and self.h > 2 and self.w > 4:
                self.step()
            self.draw_hud()
            self.scr.refresh()
            time.sleep(max(0.0, frame - (time.monotonic() - start)))


# --------------------------------------------------------------------------
# 3-D rendering (--3d)
# --------------------------------------------------------------------------
# A terminal cannot scale its font, so depth is built from four kinds of
# streams: dim characters far away, ordinary characters, braille glyphs and,
# closest to the viewer, solid glyphs drawn with quadrant blocks (2x2 pixels
# per cell) that show their side faces. The camera drifts, near streams move
# more than far ones, and that parallax is what makes the picture deep.

# 5x7 dot-matrix glyphs: seven rows, two hex digits each, bit 4 is the left dot.
FONT_5X7 = {
    "A": "0e11111f111111", "B": "1e11111e11111e", "C": "0e11101010110e", "D": "1e11111111111e",
    "E": "1f10101e10101f", "F": "1f10101e101010", "G": "0e11101711110e", "H": "1111111f111111",
    "I": "0e04040404040e", "J": "0702020202120c", "K": "11121418141211", "L": "1010101010101f",
    "M": "111b1515111111", "N": "11191513111111", "O": "0e11111111110e", "P": "1e11111e101010",
    "Q": "0e11111115120d", "R": "1e11111e141211", "S": "0f10100e01011e", "T": "1f040404040404",
    "U": "1111111111110e", "V": "11111111110a04", "W": "11111115151b11", "X": "11110a040a1111",
    "Y": "11110a04040404", "Z": "1f01020408101f", "0": "0e11131519110e", "1": "040c040404040e",
    "2": "0e11010608101f", "3": "1e01010e01011e", "4": "02060a121f0202", "5": "1f101e0101110e",
    "6": "0e10101e11110e", "7": "1f010204040404", "8": "0e11110e11110e", "9": "0e11110f01010e",
    "-": "0000001f000000", ".": "00000000000404", ":": "00040400040400", "!": "04040404040004",
    "%": "19190204081313", "/": "01010204081010", "_": "0000000000001f", "(": "02040808080402",
    ")": "08040202020408", "+": "0004041f040400", "=": "00001f001f0000", "<": "02040810080402",
    ">": "08040201020408", "*": "00150e1f0e1500", "\u0411": "1f10101e11111e",
    "\u0413": "1f101010101010", "\u0414": "060a0a0a0a1f11", "\u0416": "1515150e151515",
    "\u0417": "1e01010e01011e", "\u0418": "11111315191111", "\u0419": "0a041113151911",
    "\u041b": "07090909090911", "\u041f": "1f111111111111", "\u0423": "1111110f01010e",
    "\u0424": "0e1515150e0404", "\u0426": "12121212121f01", "\u0427": "1111110f010101",
    "\u0428": "1515151515151f", "\u0429": "15151515151f01", "\u042a": "1808080e09090e",
    "\u042b": "11111119151519", "\u042c": "1010101e11111e", "\u042d": "1e01010f01011e",
    "\u042e": "1215151d151512", "\u042f": "0f11110f050911",
}
KANA_5X7 = [
    "1f010506040408", "0102040c140404", "041f1101020408", "001f0404041f00", "021f02060a1206",
    "081f0909091216", "041f041f040404", "0f091101020408", "001f0101011f00", "0a1f0a0a020408",
    "18011901020418", "001e0202040a11", "08081f090a0807", "0f091503020408", "15151501020408",
    "04041f04040810", "041f02040e1504", "000a0a0a091111", "10121c1010100f", "1f010101020408",
    "041f041515150c", "1f01010a040200", "040408080a1319", "01010a04060910", "001e081f08080f",
    "081f090a080808", "0e001f0101020c", "0a0a0a0a020408", "0a0a0a0a0b1210", "1f11110101020c",
]
# Cyrillic capitals that share a shape with a Latin letter
LOOKALIKE = dict(zip("\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425",
                     "ABEKMHOPCTX"))

QUADRANTS = " \u2598\u259d\u2580\u2596\u258c\u259e\u259b\u2597\u259a\u2590\u259c\u2584\u2599\u259f\u2588"
BAR = "\u2581\u2582\u2583\u2584\u2585\u2586\u2587\u2588"

# Base colours: the rain and the Zabbix severities 0..5.
RGB = {"ok": (0, 255, 128), 0: (190, 200, 205), 1: (64, 160, 255), 2: (255, 214, 10),
       3: (255, 132, 0), 4: (255, 45, 55), 5: (255, 50, 225), "error": (255, 45, 55)}


def pack(r: float, g: float, b: float) -> int:
    """24-bit colour; rounded a little so that slow fades repaint fewer cells."""
    return ((min(255, int(r) + 3) & 0xFC) << 16 | (min(255, int(g) + 3) & 0xFC) << 8
            | (min(255, int(b) + 3) & 0xFC))


def scale_rgb(color: int, k: float) -> int:
    return pack((color >> 16) * k, (color >> 8 & 255) * k, (color & 255) * k)


def stream_color(style, depth: float, t: float) -> int:
    """Colour of a glyph: t = 0 at the head .. 1 at the tail, depth 0 near .. 1 far."""
    r, g, b = RGB[style]
    fog = 1.0 - 0.66 * depth
    if t <= 0:
        return pack(*((c + (255 - c) * 0.82) * (0.45 + 0.55 * fog) for c in (r, g, b)))
    white = max(0.0, 0.45 - 3.0 * t)
    k = (0.14 + 0.86 * (1.0 - t) ** 1.25) * fog
    if style == "ok":                       # the tail cools down to teal
        b += 60 * t
    return pack(*((c + (255 - c) * white) * k for c in (r, g, b)))


def glyph_bits(code: str) -> Tuple[Tuple[int, ...], ...]:
    rows = [int(code[i:i + 2], 16) for i in range(0, 14, 2)]
    return tuple(tuple(row >> (4 - x) & 1 for x in range(5)) for row in rows)


def text_columns(text: str) -> List[int]:
    """Text as pixel columns of the 5x7 font, bit N = row N; unknown -> blank."""
    out: List[int] = []
    for ch in text.upper().replace("\u0401", "\u0415"):
        ch = LOOKALIKE.get(ch, ch)
        bits = glyph_bits(FONT_5X7[ch]) if ch in FONT_5X7 else None
        for x in range(5):
            out.append(sum(bits[y][x] << y for y in range(7)) if bits else 0)
        out.append(0)
    return out[:-1]


def solid_glyph(bits, w: int, h: int, phase: int, side: int):
    """Rasterise a glyph of w x h pixels into cells [(dx, dy, char, kind)].

    kind 0: front face on the background, 1: front face against the side face,
    2: side face only. `side` is +1/-1, where the side face looks."""
    front = {(x, y + phase) for y in range(h) for x in range(w)
             if bits[y * 7 // h][x * 5 // w]}
    shifts = [(1, 0), (2, 1)] + ([(3, 1)] if w >= 13 else [])
    back = {(x + side * sx, y + sy) for x, y in front for sx, sy in shifts} - front
    cells: Dict[Tuple[int, int], List[int]] = {}
    for n, points in enumerate((front, back)):
        for x, y in points:
            masks = cells.setdefault((x >> 1, y >> 1), [0, 0])
            masks[n] |= 1 << ((x & 1) + 2 * (y & 1))
    out = []
    for (cx, cy), (f, b) in cells.items():
        if f and b:
            out.append((cx, cy, QUADRANTS[f], 1))
        elif f:
            out.append((cx, cy, QUADRANTS[f], 0))
        else:
            out.append((cx, cy, QUADRANTS[b], 2))
    return out


def braille_glyph(bits, phase: int):
    """5x7 dots as 3 x 2..3 braille cells; phase 0..3 dots down."""
    order = ((0, 3), (1, 4), (2, 5), (6, 7))
    cells: Dict[Tuple[int, int], int] = {}
    for y in range(7):
        for x in range(5):
            if bits[y][x]:
                py = y + phase
                key = (x >> 1, py >> 2)
                cells[key] = cells.get(key, 0) | 1 << order[py & 3][x & 1]
    return [(cx, cy, chr(0x2800 + m), 0) for (cx, cy), m in cells.items()]


class Canvas:
    """Cells with 24-bit colours; flush() sends only what has changed."""

    def __init__(self, w: int, h: int, bg: int, truecolor: bool):
        self.w, self.h, self.clear_bg, self.truecolor = w, h, bg, truecolor
        n = w * h
        self.old: Tuple[list, list, list] = ([""] * n, [0] * n, [0] * n)
        self.sgr: Dict[Tuple[int, int], str] = {}
        self.clear()

    def clear(self):
        n = self.w * self.h
        self.ch = [" "] * n
        self.fg = [0] * n
        self.bg = [self.clear_bg] * n

    def text(self, x: int, y: int, s: str, fg: int, bg: Optional[int] = None):
        if not 0 <= y < self.h:
            return
        base = y * self.w
        for i, c in enumerate(s):
            if 0 <= x + i < self.w:
                self.ch[base + x + i] = c
                self.fg[base + x + i] = fg
                if bg is not None:
                    self.bg[base + x + i] = bg

    def code(self, color: int, layer: int) -> str:
        """SGR parameters, layer 38 = foreground, 48 = background."""
        key = (color, layer)
        s = self.sgr.get(key)
        if s is None:
            r, g, b = color >> 16, color >> 8 & 255, color & 255
            if color < 0:
                s = str(layer + 1)                      # terminal default
            elif self.truecolor:
                s = "%d;2;%d;%d;%d" % (layer, r, g, b)
            else:
                cube = [0 if v < 48 else 1 if v < 115 else (v - 35) // 40 for v in (r, g, b)]
                s = "%d;5;%d" % (layer, 16 + 36 * cube[0] + 6 * cube[1] + cube[2])
            if len(self.sgr) > 20000:
                self.sgr.clear()
            self.sgr[key] = s
        return s

    def flush(self) -> str:
        ch, fg, bg, w = self.ch, self.fg, self.bg, self.w
        och, ofg, obg = self.old
        out: List[str] = []
        cur_f = cur_b = None
        for y in range(self.h):
            a, e = y * w, y * w + w
            if ch[a:e] == och[a:e] and fg[a:e] == ofg[a:e] and bg[a:e] == obg[a:e]:
                continue
            last = -2
            for i in range(a, e):
                c, f, b = ch[i], fg[i], bg[i]
                if c == och[i] and b == obg[i] and (f == ofg[i] or c == " "):
                    continue
                if i != last + 1:
                    out.append("\x1b[%d;%dH" % (y + 1, i - a + 1))
                if b != cur_b:
                    out.append("\x1b[%sm" % self.code(b, 48))
                    cur_b = b
                if f != cur_f and c != " ":
                    out.append("\x1b[%sm" % self.code(f, 38))
                    cur_f = f
                out.append(c)
                last = i
        self.old = (ch, fg, bg)
        if not out:
            return ""
        # synchronized update: terminals that know it show the frame at once
        return "\x1b[?2026h" + "".join(out) + "\x1b[0m\x1b[?2026l"


class Stream:
    __slots__ = ("p", "u", "z", "y", "v", "n", "level", "seq", "lut", "side_lut",
                 "w", "h", "pitch", "bright")


class Rain3D(RainBase):
    NEAR, MID, FAR = 0.8, 3.0, 7.0

    def __init__(self, args, poller: Poller, size: Tuple[int, int]):
        super().__init__(args, poller)
        self.glyphs = CHARSETS[args.charset]
        if args.charset == "katakana":
            shapes = KANA_5X7 + [FONT_5X7[c] for c in "0123456789"]
        else:
            shapes = [FONT_5X7[c] for c in CHARSETS[args.charset] if c in FONT_5X7]
        self.shapes = [glyph_bits(s) for s in shapes]
        self.back = -1 if args.transparent else pack(0, 2, 2)
        self.cache: Dict[tuple, list] = {}
        self.luts: Dict[tuple, list] = {}
        self.dims: Dict[Tuple[int, float], int] = {}
        self.time = 0.0
        self.quality = 1.0
        self.names: List[list] = []            # vertical names: p, u, row, text, age
        self.holo: Optional[dict] = None       # solid text: host name or a new problem
        self.next_holo = 5.0
        self.holo_order: List[str] = []
        self.wave: Optional[Tuple[float, object]] = None      # start time, severity
        self.resize(size)

    # -- layout ------------------------------------------------------------

    def resize(self, size: Tuple[int, int]):
        self.w, self.h = max(1, size[0]), max(1, size[1])
        self.canvas = Canvas(self.w, self.h, self.back, self.args.colors == "truecolor")
        cx, cy = self.w / 2.0, self.h / 2.0
        self.dist = [math.hypot(x - cx, (y - cy) * 2.0)
                     for y in range(self.h) for x in range(self.w)]
        self.layout()

    def layout(self):
        """Every host owns a sector of the view, from the front to the back."""
        fps = self.args.fps
        hosts = list(self.snapshot.hosts) if self.snapshot else []
        if len(hosts) > self.w:
            hosts.sort(key=lambda h: (h.severity, h.cpu or 0), reverse=True)
            hosts = sorted(hosts[:self.w], key=lambda h: h.name.lower())
        self.host_params = [HostParams(h, fps) for h in hosts] or [HostParams(None, fps)]
        self.host_names = [h.name for h in hosts]
        n = len(self.host_params)
        self.sector = {id(p): (2.0 * i / n - 1.0, 2.0 * (i + 1) / n - 1.0)
                       for i, p in enumerate(self.host_params)}
        every = self.args.label_every
        self.next_label = {id(p): self.time + self.rng.uniform(0.05, 0.6) * every
                           for p in self.host_params if p.label}
        self.streams: Dict[int, List[Stream]] = {id(p): [] for p in self.host_params}
        self.names = []
        self.holo = None
        for p in self.host_params:             # start with a full screen
            self.populate(p, warm=True)

    @property
    def rows(self) -> int:
        return max(1, self.h - (2 if self.hud else 0))

    # -- streams -----------------------------------------------------------

    def wanted(self, p: HostParams) -> int:
        act = max(0.0, (p.speed * self.args.fps / 20.0 - 0.25) / 0.85)
        a, b = self.sector[id(p)]
        cols = (b - a) / 2.0 * self.w
        per_col = (1.3 + 3.0 * act ** 0.8) * (0.6 + self.rows / 100.0)
        return max(2, int(cols * per_col * self.quality / self.args.spacing))

    def populate(self, p: HostParams, warm: bool = False):
        have = self.streams[id(p)]
        need = self.wanted(p) - len(have)
        if need <= 0:
            return
        if not warm:                           # keep the arrivals irregular
            need = sum(self.rng.random() < 0.10 for _ in range(need))
        for _ in range(need):
            have.append(self.new_stream(p, warm))

    def new_stream(self, p: HostParams, warm: bool) -> Stream:
        rng = self.rng
        s = Stream()
        s.p = p
        a, b = self.sector[id(p)]
        margin = 0.10                          # the camera looks past the edges
        s.u = rng.uniform(a - margin * (a <= -1.0), b + margin * (b >= 1.0))
        pick = rng.random()
        if pick < 0.60:
            s.level, s.z = 0, rng.uniform(3.8, self.FAR)
        elif pick < 0.91:
            s.level, s.z = 1, rng.uniform(2.2, 3.8)
        elif pick < 0.973:
            s.level, s.z = 2, rng.uniform(1.4, 2.0)
        else:
            s.level, s.z = 3, rng.uniform(0.62, 1.0)
        glyphs = max(4, int(p.length * rng.uniform(0.7, 1.5)))
        s.bright = 1.0
        if s.level == 3:
            s.w = max(10, int(round(10 / s.z)))
            s.h = max(7, int(round(7 / s.z)))
            s.pitch = s.h + 2                  # half rows
            glyphs = max(3, int(glyphs * 0.55))
        elif s.level == 2:
            s.w, s.h, s.pitch = 5, 7, 8        # quarter rows
            glyphs = max(4, int(glyphs * 0.8))
        else:
            s.w = s.h = s.pitch = 1
        s.n = glyphs
        speed = p.speed * rng.uniform(0.75, 1.25)
        s.v = max(0.06, speed * (0.35 + 1.1 / s.z))
        pool = self.glyphs if s.level < 2 else range(len(self.shapes))
        s.seq = [rng.choice(pool) for _ in range(64)]
        style = p.style if rng.random() < p.tint else "ok"
        depth = min(1.0, max(0.0, (s.z - self.NEAR) / (self.FAR - self.NEAR)))
        s.lut = self.lut(style, depth, s.n)
        s.side_lut = self.lut(style, depth, s.n, 0.34) if s.level == 3 else None
        tail = self.tail_rows(s)
        s.y = rng.uniform(0, self.rows + tail) if warm else -rng.uniform(0, 3)
        return s

    def tail_rows(self, s: Stream) -> float:
        return s.n * s.pitch / (1.0, 1.0, 4.0, 2.0)[s.level]

    def lut(self, style, depth: float, n: int, shade: float = 1.0) -> List[int]:
        key = (style, round(depth * 12), n, shade)
        colors = self.luts.get(key)
        if colors is None:
            d = key[1] / 12.0
            colors = [stream_color(style, d, i / float(n)) for i in range(n)]
            if shade != 1.0:
                colors[0] = colors[min(1, n - 1)]
                colors = [scale_rgb(c, shade) for c in colors]
            self.luts[key] = colors
        return colors

    def camera(self) -> Tuple[float, float]:
        t = self.time
        return (0.075 * math.sin(t * 0.31) + 0.03 * math.sin(t * 0.13 + 1.0),
                0.05 * math.sin(t * 0.21 + 2.0))

    def project(self, u: float, z: float, cam: Tuple[float, float]) -> Tuple[float, float]:
        """Screen column, and the vertical shift, of a line at (u, z)."""
        k = 1.0 / z - 1.0 / self.MID
        return self.w * (0.5 + u / 2.0 + cam[0] * k), self.h * cam[1] * k

    def draw_chars(self, s: Stream, cam):
        cv, w, rows = self.canvas, self.w, self.rows
        x, dy = self.project(s.u, s.z, cam)
        x = int(x)
        if not 0 <= x < w:
            return
        head = int(s.y + dy)
        ch, fg, seq, lut = cv.ch, cv.fg, s.seq, s.lut
        first = max(0, head - rows + 1)
        i = (head - first) * w + x
        for k in range(first, min(s.n, head + 1)):
            ch[i] = seq[(head - k) & 63]
            fg[i] = lut[k]
            i -= w
        if s.level == 1 and 0 <= head < rows and self.back >= 0:
            cv.bg[head * w + x] = self.dim(lut[min(2, s.n - 1)], 0.3)      # the head glows

    def draw_shapes(self, s: Stream, cam):
        cv, w, rows, cache = self.canvas, self.w, self.rows, self.cache
        ch, fg, bg = cv.ch, cv.fg, cv.bg
        x, dy = self.project(s.u, s.z, cam)
        solid = s.level == 3
        sub = 2 if solid else 4                # pixels per cell, vertically
        head = int((s.y + dy) * sub)
        x0 = int(x) - s.w // 4
        side = 1 if x < w / 2.0 else -1        # side faces look at the centre
        cw = (s.w + 1) // 2
        gh = (s.h + sub - 1) // sub
        # glyphs keep their place on the screen grid while the head moves on
        slot = head // s.pitch
        for k in range(s.n):
            top = (slot - k) * s.pitch
            if top < -s.h:
                break
            row = top // sub
            if row >= rows:
                continue
            shape = s.seq[(slot - k) & 63]
            key = (shape, s.w, s.h, top % sub, side) if solid else (shape, top % sub)
            cells = cache.get(key)
            if cells is None:
                cells = cache[key] = (
                    solid_glyph(self.shapes[shape], s.w, s.h, top % sub, side) if solid
                    else braille_glyph(self.shapes[shape], top % sub))
            front = s.lut[k]
            back = s.side_lut[k] if solid else 0
            glow = self.dim(s.lut[min(2, s.n - 1)], 0.24 - 0.1 * k) if k < 2 and self.back >= 0 else None
            # what is behind the glyph is hidden: that is what makes it solid
            for cy in range(max(0, row), min(rows, row + gh)):
                base = cy * w
                for cx in range(max(0, x0), min(w, x0 + cw)):
                    ch[base + cx] = " "
                    if glow is not None:
                        bg[base + cx] = glow
            for dx, dyc, c, kind in cells:
                cx, cy = x0 + dx, row + dyc
                if 0 <= cx < w and 0 <= cy < rows:
                    j = cy * w + cx
                    ch[j] = c
                    fg[j] = back if kind == 2 else front
                    if kind == 1:
                        bg[j] = back

    def dim(self, color: int, k: float) -> int:
        key = (color, k)
        c = self.dims.get(key)
        if c is None:
            if len(self.dims) > 20000:
                self.dims.clear()
            c = self.dims[key] = scale_rgb(color, k)
        return c

    # -- names -------------------------------------------------------------

    def spell(self, p: HostParams):
        """A host name decodes itself, top to bottom, inside its own sector."""
        text = p.label
        a, b = self.sector[id(p)]
        if len(text) + 2 <= self.rows:
            row = self.rng.randrange(max(1, (self.rows - len(text)) * 2 // 3))
            mid, half = (a + b) / 2.0, (b - a) / 2.0
            self.names.append([p, mid + self.rng.uniform(-0.6, 0.6) * half, row, text, 0.0])

    def draw_names(self, cam, dt: float):
        cv, w = self.canvas, self.w
        alive = []
        for item in self.names:
            p, u, row, text, age = item
            item[4] = age = age + dt
            life = len(text) / 12.0 + 6.0
            if age > life:
                continue
            alive.append(item)
            x = int(self.project(u, 1.6, cam)[0])
            if not 1 <= x < w - 1:
                x = max(1, min(w - 2, x))
            fade = min(1.0, (life - age) / 1.2)
            r, g, b = (225, 255, 238) if p.style == "ok" else RGB[p.style]
            color = pack(r * fade, g * fade, b * fade)
            shown = int(age * 12)
            for i, c in enumerate(text[:shown + 1]):
                y = row + i
                if y >= self.rows:
                    break
                if i > shown - 4 and c != " ":
                    c = self.rng.choice(self.glyphs)       # still decoding
                j = y * w + x
                cv.fg[j - 1] = self.dim(cv.fg[j - 1], 0.4)
                cv.fg[j + 1] = self.dim(cv.fg[j + 1], 0.4)
                cv.ch[j], cv.fg[j], cv.bg[j] = c, color, self.back
        self.names = alive

    # -- solid text --------------------------------------------------------

    def show_text(self, title: str, note: str, style, u: float, v: float,
                  life: float, share: float, alarm: bool = False):
        """Rotating extruded text; `share` is the wanted part of the width."""
        for name in (title, title.split(".")[0], title[:12], title[:8]):
            cols = text_columns(name)
            room = self.w * (0.92 if alarm else 0.6)
            if len(cols) <= room:              # two pixels per dot at least
                break
        else:
            return False
        if self.rows < 12:
            return False
        px = max(2.0, min(2.0 * self.w * share / len(cols), self.rows / 5.0))
        self.holo = {"cols": cols, "note": note, "style": style, "u": u, "v": v, "px": px,
                     "age": 0.0, "life": life, "alarm": alarm}
        return True

    def draw_text(self, dt: float):
        o = self.holo
        if o is None:
            return
        o["age"] += dt
        age, life = o["age"], o["life"]
        if age > life:
            self.holo = None
            return
        cv, w, rows = self.canvas, self.w, self.rows
        cols, px = o["cols"], o["px"]
        n = len(cols)
        half = n / 2.0
        # swings in from the side, sways, swings out
        turn = (0.42 if px > 4 else 0.25) * math.sin(age * 1.15 + 0.5)
        turn += 1.25 * max(0.0, 1.0 - age / 0.8) ** 2 - 1.25 * max(0.0, 1.0 - (life - age) / 0.6) ** 2
        c, s = math.cos(turn), math.sin(turn)
        dist = n * 0.9 + 20.0
        f = px * dist
        width = n * px / 4.0 + 3               # half width in cells
        cx = max(width, min(w - width, (0.5 + o["u"] / 2.0) * w)) if width * 2 < w else w / 2.0
        tall = 7 * px / 4.0                    # rows
        cy = max(tall / 2 + 1, min(rows - tall / 2 - 3, o["v"] * rows))
        cxp, cyp = cx * 2.0, cy * 2.0
        r, g, b = RGB[o["style"]]
        # darken the rain behind
        for y in range(max(0, int(cy - tall * 0.75 - 1)), min(rows, int(cy + tall * 0.75 + 3))):
            for j in range(y * w + max(0, int(cx - width - 2)),
                           y * w + min(w, int(cx + width + 2))):
                cv.fg[j] = self.dim(cv.fg[j], 0.3)
                cv.bg[j] = self.back
        pixels: Dict[int, int] = {}
        pw = w * 2
        layers = max(1, min(7, int(px * 1.3) - 1))       # small text: thin letters
        shine = (age * 0.55) % 1.6 * (n + 14) - 7        # a highlight runs along
        faces = [pack(*((v + (255 - v) * (0.55 - 0.07 * i)) * (1.0 - 0.07 * i) for v in (r, g, b)))
                 for i in range(7)]
        flare = pack(255, 255, 255)
        x_lo, x_hi = int(max(0, cxp - width * 2.4)), int(min(pw, cxp + width * 2.4))
        for layer in range(layers, -1, -1):
            depth = layer * 0.55
            k = (0.46 if px > 4 else 0.3) - 0.05 * layer
            shade = pack(r * k, g * k, b * k)
            for x in range(x_lo, x_hi):
                sx = x + 0.5 - cxp
                den = f * c + sx * s
                if den <= 0:
                    continue
                u = (sx * (dist + depth * c) - f * depth * s) / den
                i = int(u + half)
                if u + half < 0 or i >= n or not cols[i]:
                    continue
                size = f / (dist - u * s + depth * c) * 0.5   # rows of pixels per dot
                bits, row = cols[i], 0
                while bits:
                    if bits & 1:
                        color = shade if layer else (flare if abs(i - shine) < 1.5 else faces[row])
                        y0 = int(cyp + (row - 3.5) * size + 0.5)
                        y1 = int(cyp + (row - 2.5) * size + 0.5)
                        for y in range(max(0, y0), min(rows * 2, max(y1, y0 + 1))):
                            pixels[y * pw + x] = color
                    bits >>= 1
                    row += 1
        cells: Dict[int, List[int]] = {}
        for key, color in pixels.items():
            y, x = divmod(key, pw)
            quad = cells.setdefault((y >> 1) * w + (x >> 1), [-2, -2, -2, -2])
            quad[(x & 1) + 2 * (y & 1)] = color
        lit = set(faces) | {flare}
        for j, quad in cells.items():
            # a cell has two colours: the face wins, then whatever is commoner
            kinds = sorted(set(quad), key=lambda v: (v in lit, v != -2, quad.count(v)))
            top = kinds[-1]
            rest = max((v for v in kinds[:-1]), key=quad.count, default=-2)
            cv.ch[j] = QUADRANTS[sum(1 << q for q in range(4) if quad[q] == top)]
            cv.fg[j] = top
            cv.bg[j] = self.back if rest == -2 else rest
        full = o["note"][:max(0, w - 4)]
        note = full[:int(age * 45)]
        if note:
            y = int(cy + tall * 0.62 + 1.5)
            fade = min(1.0, (life - age) / 0.6)
            color = pack(*((v + (255 - v) * 0.5) * fade for v in (r, g, b)))
            x = max(2, min(w - 2 - len(full), int(cx - len(full) / 2.0)))
            cv.text(x, min(rows - 1, y), note, color, self.back)

    def on_problem(self, worst: ProblemEvent):
        self.wave = (self.time, worst.severity)
        self.show_text(worst.host, "[ %s ]  %s" % (SEVERITY_NAMES[worst.severity].upper(),
                                                    worst.description),
                       worst.severity, 0.0, 0.45, 6.0, 0.72, alarm=True)

    def next_name(self):
        """Hosts take turns to show their name; those with problems first."""
        if not self.snapshot or not self.host_names:
            return
        by_name = {h.name: (h, p) for h, p in zip(self.snapshot.hosts, self.host_params)
                   if h.hostid == p.hostid}
        self.holo_order = [x for x in self.holo_order if x in by_name]
        if not self.holo_order:
            names = list(by_name)
            self.rng.shuffle(names)
            self.holo_order = sorted(names, key=lambda x: -by_name[x][0].severity)
        if not self.holo_order:
            return
        h, p = by_name[self.holo_order.pop(0)]
        parts = []
        if h.cpu is not None:
            parts.append("cpu %d%%" % round(h.cpu))
        if h.net is not None:
            parts.append("net %s" % human_bps(h.net))
        if h.problems:
            parts.append("%d problem%s, worst %s" % (
                h.problems, "" if h.problems == 1 else "s", SEVERITY_NAMES[h.severity]))
        a, b = self.sector[id(p)]
        self.show_text(h.name, "  \u00b7  ".join(parts), p.style, (a + b) / 2.0,
                       self.rng.uniform(0.2, 0.7), 6.0, 0.3)

    def draw_wave(self):
        """A new problem: a ring runs outwards and tears the picture."""
        start, sev = self.wave
        age = self.time - start
        reach = age * self.w * 0.75
        if age > 1.6:
            self.wave = None
            return
        cv, w, rng = self.canvas, self.w, self.rng
        hot, warm = stream_color(sev, 0.0, 0.05), stream_color(sev, 0.0, 0.35)
        glow = self.dim(stream_color(sev, 0.0, 0.2), 0.25)
        for j in range(self.rows * w):
            d = reach - self.dist[j]
            if 0 <= d < 14:
                cv.fg[j] = hot if d < 4 else warm
                if d < 6 and self.back >= 0:
                    cv.bg[j] = glow
        if age < 0.6:
            for _ in range(max(2, self.rows // 5)):
                y = rng.randrange(self.rows)
                k = rng.choice((-7, -4, -2, 2, 4, 7)) % w
                a, e = y * w, y * w + w
                for buf in (cv.ch, cv.fg, cv.bg):
                    line = buf[a:e]
                    buf[a:e] = line[k:] + line[:k]

    # -- status ------------------------------------------------------------

    def draw_hud(self):
        if not self.hud or self.h < 4:
            return
        cv, w = self.canvas, self.w
        # who owns which sector, with a load bar
        base = (self.h - 2) * w
        for j in range(base, base + w):
            cv.ch[j], cv.bg[j] = " ", self.back
        if self.host_names:
            loads = {h.hostid: h.cpu for h in self.snapshot.hosts}
            for p, name in zip(self.host_params, self.host_names):
                a, b = self.sector[id(p)]
                x0, x1 = int((a + 1) / 2 * w + 0.5), int((b + 1) / 2 * w + 0.5)
                room = x1 - x0 - 1
                if room < 1:
                    continue
                color = stream_color(p.style, 0.0, 0.3)
                cpu = loads.get(p.hostid)
                if cpu is not None:
                    cv.text(x0, self.h - 2, BAR[min(7, int(cpu / 12.5))],
                            stream_color(p.style, 0.0, 0.1))
                if room >= 6:
                    name = name.split(".")[0]
                    if len(name) > room - 1:   # the end tells web-01 from web-02
                        name = name[:room - 4] + "\u2026" + name[-2:]
                    cv.text(x0 + 1, self.h - 2, name, color)
        line, style = self.status(w)
        r, g, b = RGB[style]
        if style == "ok":
            cv.text(0, self.h - 1, line, pack(150, 255, 200), pack(0, 44, 26))
        else:
            cv.text(0, self.h - 1, line, pack(0, 0, 0) if style != "error" else pack(255, 255, 255),
                    pack(r * 0.9, g * 0.9, b * 0.9))

    # -- frame -------------------------------------------------------------

    def step(self, dt: float):
        """Advance the scene by dt seconds and draw it on the canvas."""
        self.time += dt
        frames = dt * self.args.fps            # speeds are per frame
        rng = self.rng
        cam = self.camera()
        self.canvas.clear()
        levels: List[List[Stream]] = [[], [], [], []]
        for p in self.host_params:
            self.populate(p)
            keep = []
            for s in self.streams[id(p)]:
                s.y += s.v * frames
                if s.y - self.tail_rows(s) > self.rows + 4:
                    continue
                if rng.random() < 0.12:        # a glyph flickers
                    pool = self.glyphs if s.level < 2 else range(len(self.shapes))
                    s.seq[rng.randrange(64)] = rng.choice(pool)
                keep.append(s)
                levels[s.level].append(s)
            self.streams[id(p)] = keep
        for level in (0, 1):
            for s in levels[level]:
                self.draw_chars(s, cam)
        for s in levels[2]:
            self.draw_shapes(s, cam)
        for s in sorted(levels[3], key=lambda s: -s.z):
            self.draw_shapes(s, cam)
        if self.labels:
            for p in self.host_params:
                due = self.next_label.get(id(p))
                if due is not None and self.time >= due:
                    self.next_label[id(p)] = (self.time + rng.uniform(0.6, 1.4)
                                              * self.args.label_every)
                    self.spell(p)
            if self.holo is None and self.time >= self.next_holo:
                self.next_name()
                self.next_holo = self.time + 14.0
        self.draw_names(cam, dt)
        self.draw_text(dt)
        if self.wave:
            self.draw_wave()

    def key(self, key: str) -> bool:
        """Handle a key; False means quit."""
        if key in ("q", "Q", "\x1b", "\x03") or self.args.screensaver:
            return False
        if key in "hH":
            self.hud = not self.hud
        elif key in "lL":
            self.labels = not self.labels
            if not self.labels:
                self.names = []
        elif key in "nN":
            self.labels = True
            self.names = []
            for p in self.host_params:
                if p.label:
                    self.spell(p)
        elif key in "tT":
            self.test_problem()
        elif key == " ":
            self.paused = not self.paused
        return True


def run_3d(args, poller: Poller) -> int:
    try:
        import select
        import signal
        import termios
        import tty
    except ImportError:
        print("--3d needs a Unix terminal. On Windows use WSL.", file=sys.stderr)
        return 1
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("--3d must run in a terminal.", file=sys.stderr)
        return 1
    fd_in, fd_out = sys.stdin.fileno(), sys.stdout.fileno()

    def write(text: str):
        data = text.encode("utf-8", "replace")
        while data:
            data = data[os.write(fd_out, data):]

    def stop(_signum, _frame):
        raise SystemExit(0)

    saved = termios.tcgetattr(fd_in)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    poller.start()
    try:
        tty.setraw(fd_in, termios.TCSANOW)
        # alternate screen, no cursor, no line wrap
        write("\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[2J")
        size = tuple(os.get_terminal_size(fd_out))
        rain = Rain3D(args, poller, size)
        frame = 1.0 / args.fps
        last = time.monotonic()
        busy = 0.0
        while True:
            start = time.monotonic()
            dt = min(0.25, start - last)
            last = start
            now = tuple(os.get_terminal_size(fd_out))
            if now != size:
                size = now
                write("\x1b[2J")
                rain.resize(size)
            rain.apply_snapshot()
            if not rain.paused and rain.h > 3 and rain.w > 10:
                rain.step(dt)
            rain.draw_hud()
            write(rain.canvas.flush())
            if rain.paused:                    # keep the frozen picture intact
                rain.canvas.ch, rain.canvas.fg, rain.canvas.bg = (
                    list(b) for b in rain.canvas.old)
            spent = time.monotonic() - start
            # a slow machine or link gets fewer streams rather than a slideshow
            busy += (spent - busy) * 0.05
            if busy > frame * 0.8:
                rain.quality = max(0.35, rain.quality - 0.01)
            elif busy < frame * 0.5:
                rain.quality = min(1.0, rain.quality + 0.005)
            if select.select([fd_in], [], [], max(0.002, frame - spent))[0]:
                data = os.read(fd_in, 64).decode("utf-8", "ignore")
                if not data:
                    return 0
                if len(data) > 1 and data[0] == "\x1b":
                    if args.screensaver:
                        return 0
                    continue                   # arrows and other sequences
                for key in data:
                    if not rain.key(key):
                        return 0
    finally:
        write("\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l")
        termios.tcsetattr(fd_in, termios.TCSADRAIN, saved)


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="real-matrix",
        description="Matrix-style digital rain in the terminal, driven by Zabbix metrics.",
        epilog="The API token is read from --token-file, ZABBIX_TOKEN_FILE or ZABBIX_TOKEN "
               "(it is never accepted on the command line, where other users could see it).")
    src = p.add_argument_group("data source")
    src.add_argument("--url", default=os.environ.get("ZABBIX_URL"),
                     help="Zabbix frontend URL, e.g. https://zabbix.example.com "
                          "(env ZABBIX_URL)")
    src.add_argument("--token-file", default=os.environ.get("ZABBIX_TOKEN_FILE"),
                     help="file with the API token (env ZABBIX_TOKEN_FILE)")
    src.add_argument("--group", action="append", default=None,
                     help="only hosts of this host group; repeat for several "
                          "(env ZABBIX_GROUPS, comma separated)")
    src.add_argument("--min-severity", type=int, default=2, choices=range(6),
                     help="ignore problems below this severity (default 2 = warning)")
    src.add_argument("--interval", type=float, default=None,
                     help="seconds between API polls (default 30, demo 3)")
    src.add_argument("--insecure", action="store_true", default=env_flag("ZABBIX_INSECURE"),
                     help="do not verify the TLS certificate (env ZABBIX_INSECURE=1)")
    src.add_argument("--ca-file", default=os.environ.get("ZABBIX_CA_FILE"),
                     help="CA bundle for a private certificate authority (env ZABBIX_CA_FILE)")
    src.add_argument("--timeout", type=float, default=10.0, help="API timeout, seconds")
    src.add_argument("--cpu-key", default=DEFAULT_CPU_KEY,
                     help="regex for CPU utilisation item keys (percent, averaged per host)")
    src.add_argument("--net-key", default=DEFAULT_NET_KEY,
                     help="regex for traffic item keys (bits per second, summed per host)")
    src.add_argument("--stale", type=float, default=900.0,
                     help="ignore values older than this many seconds (default 900)")
    src.add_argument("--demo", action="store_true", help="simulated hosts, no Zabbix needed")
    src.add_argument("--demo-hosts", type=int, default=12, help="number of simulated hosts")
    src.add_argument("--check", action="store_true",
                     help="poll once, print what was found and exit")

    look = p.add_argument_group("look")
    look.add_argument("--3d", action="store_true", dest="three_d",
                      help="deep picture: near and far streams, solid glyphs, rotating text")
    look.add_argument("--colors", choices=["truecolor", "256"], default="truecolor",
                      help="colours of the --3d picture (default truecolor)")
    look.add_argument("--charset", choices=sorted(CHARSETS), default=None,
                      help="glyphs (default katakana on UTF-8 terminals, otherwise ascii)")
    look.add_argument("--fps", type=float, default=20.0, help="frames per second (default 20)")
    look.add_argument("--spacing", type=int, default=1,
                      help="use every N-th column; 2 gives the airy look of the film")
    look.add_argument("--label-every", type=float, default=30.0,
                      help="average seconds between host name streams of one host (default 30)")
    look.add_argument("--no-labels", action="store_true", help="never spell host names")
    look.add_argument("--no-hud", action="store_true", help="hide the status line")
    look.add_argument("--anonymize", action="store_true",
                      help="show host-01, host-02... instead of names, hide problem texts")
    look.add_argument("--screensaver", action="store_true", help="exit on any key")
    look.add_argument("--transparent", action="store_true",
                      help="keep the terminal background instead of black")
    look.add_argument("--seed", type=int, default=None, help="random seed")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    args = p.parse_args(argv)

    if args.group is None:
        env = os.environ.get("ZABBIX_GROUPS", "")
        args.group = [g.strip() for g in env.split(",") if g.strip()]
    if args.interval is None:
        args.interval = 3.0 if args.demo else 30.0
    args.interval = max(1.0, args.interval)
    args.fps = max(2.0, min(60.0, args.fps))
    args.spacing = max(1, args.spacing)
    args.label_every = max(1.0, args.label_every)
    if args.charset is None:
        enc = (locale.getpreferredencoding(False) or "").lower().replace("-", "")
        args.charset = "katakana" if enc == "utf8" else "ascii"
    return p, args


def read_token(args) -> Optional[str]:
    if args.token_file:
        with open(os.path.expanduser(args.token_file), encoding="utf-8") as f:
            return f.read().strip() or None
    return os.environ.get("ZABBIX_TOKEN", "").strip() or None


def build_source(parser, args):
    if args.demo:
        return DemoSource(args.demo_hosts, args.seed)
    if not args.url:
        parser.error("set --url or ZABBIX_URL (or use --demo)")
    try:
        token = read_token(args)
    except OSError as e:
        parser.error("cannot read token file: %s" % e)
    if not token:
        parser.error("no API token: set ZABBIX_TOKEN_FILE or ZABBIX_TOKEN")
    client = ZabbixClient(args.url, token, verify=not args.insecure,
                          ca_file=args.ca_file, timeout=args.timeout)
    return ZabbixSource(client, args.group, args.min_severity,
                        args.cpu_key, args.net_key, args.stale)


def human_bps(v: Optional[float]) -> str:
    if v is None:
        return "-"
    for unit in ("bps", "Kbps", "Mbps", "Gbps"):
        if v < 1000:
            return "%.0f %s" % (v, unit)
        v /= 1000.0
    return "%.1f Tbps" % v


def run_check(source, hide_names: bool) -> int:
    try:
        snap = source.fetch()
    except ZabbixError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1
    if hide_names:
        snap = anonymize(snap)
    print("source: %s, hosts: %d" % (snap.source, len(snap.hosts)))
    width = max([4] + [len(h.name) for h in snap.hosts])
    print("%-*s  %5s  %10s  %s" % (width, "host", "cpu", "traffic", "problems"))
    for h in snap.hosts:
        cpu = "-" if h.cpu is None else "%d%%" % round(h.cpu)
        prob = "-" if h.severity < 0 else "%d, worst %s" % (h.problems, SEVERITY_NAMES[h.severity])
        print("%-*s  %5s  %10s  %s" % (width, h.name, cpu, human_bps(h.net), prob))
    no_cpu = sum(1 for h in snap.hosts if h.cpu is None)
    if no_cpu:
        print("\n%d host(s) without a fresh CPU value: their streams stay slow. "
              "See --cpu-key." % no_cpu)
    return 0


def main(argv=None) -> int:
    locale.setlocale(locale.LC_ALL, "")
    parser, args = parse_args(argv)
    source = build_source(parser, args)
    if args.check:
        return run_check(source, args.anonymize)
    if args.three_d:
        if args.charset == "ascii" and (locale.getpreferredencoding(False) or "").lower() \
                .replace("-", "") != "utf8":
            print("--3d needs a UTF-8 terminal.", file=sys.stderr)
            return 1
        poller = Poller(source, args.interval, args.anonymize)
        try:
            return run_3d(args, poller)
        except KeyboardInterrupt:
            return 0
        finally:
            poller.stop()
    try:
        import curses
    except ImportError:
        print("The curses module is missing. On Windows use WSL or "
              "`pip install windows-curses`.", file=sys.stderr)
        return 1
    poller = Poller(source, args.interval, args.anonymize)
    poller.start()

    def ui(scr):
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        scr.nodelay(True)
        scr.keypad(True)
        Rain(scr, curses, args, poller).run()

    try:
        curses.wrapper(ui)
    except KeyboardInterrupt:
        pass
    finally:
        poller.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
