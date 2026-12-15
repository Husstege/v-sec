"""Only JSON crosses the relay boundary. A Windows harness supplies the trusted side."""
import base64, os
import hashlib
import json
import os
from pathlib import Path
import platform
import queue
import re
import subprocess
import sys
import threading
from gateway_lab import JsonPipe, require, sha, wire

HERE = Path(__file__).resolve().parent
LIMIT = 32768


def unique(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out and k != "$bytes", "reserved or duplicate key")
        out[k] = v
    return out


class Worker:
    def __init__(self, ctx, target, *args):
        local, peer = ctx.Pipe()
        self.pipe = JsonPipe(local)
        self.process = ctx.Process(target=target, args=(JsonPipe(peer), *args))
        self.process.start()
        peer.close()
        try:
            self.pk = self.read()
        except BaseException:
            self.close()
            raise

    def send(self, value):
        self.pipe.send(value)

    def read(self):
        require(self.pipe.poll(45), "local process timeout")
        return self.pipe.recv()

    def close(self, expected=0):
        if self.process.is_alive() and expected == 0:
            try:
                self.send(None)
            except (BrokenPipeError, OSError):
                pass
        self.process.join(8)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(8)
        self.pipe.close()
        require(self.process.exitcode == expected, "worker exit")
        return self.process.exitcode


class Channel:
    def __init__(self, remote, identity, truth):
        self.trace = hashlib.sha256()
        self.frames = self.size = 0
        self.hits = 0
        self.patterns = set()
        for value in truth.values():
            raw = value.encode()
            self.patterns.update([raw, wire(value), raw.hex().encode(), base64.b64encode(raw)])
        self.positive = sum(self.matches(x) > 0 for x in self.patterns)
        require(self.positive == len(self.patterns) == 16, "stream control")
        if remote:
            require(re.fullmatch(r"/tmp/vsec-gw2-[a-zA-Z0-9]{6,20}/relay[.]py", remote), "remote path")
            require(identity and identity.is_file(), "SSH identity")
            host=os.environ['E59_HOST']
            require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,150}",host),"SSH alias")
            args = ["ssh", "-T", "-i", str(identity), "-o", "IdentitiesOnly=yes",
                    "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=8", "-o", "ClearAllForwardings=yes",
                    "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
                    host, "python3 -I -S -B -u " + remote]
        else:
            args = [sys.executable, "-I", "-S", "-B", "-u", str(HERE/"relay.py")]
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.q = queue.Queue(4)
        threading.Thread(target=self.lines, daemon=True).start()
        try:
            self.info = self.read()
            require(set(self.info) == {"platform","python","sha256"}, "gateway greeting")
            require(self.info["sha256"] == sha((HERE/"relay.py").read_bytes()), "gateway code mismatch")
            require(self.info["platform"] == ("Linux" if remote else platform.system()), "gateway platform")
            require(re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", self.info["python"]), "python version")
        except BaseException:
            self.proc.kill()
            self.proc.wait()
            raise

    def lines(self):
        while True:
            frame = self.proc.stdout.readline(LIMIT+1)
            self.q.put(frame)
            if not frame or len(frame) > LIMIT:
                return

    def matches(self, data):
        return sum(p in data for p in self.patterns)

    def inspect(self, data, direction):
        require(len(data) <= LIMIT and data.endswith(b"\n"), "gateway frame")
        self.trace.update(direction + data)
        self.frames += 1
        self.size += len(data)
        self.hits += self.matches(data)
        require(not self.hits, "synthetic field encoding detected in relay traffic")

    def send(self, x):
        data = wire(x) + b"\n"
        self.inspect(data,b">")
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def read(self):
        frame = self.q.get(timeout=40)
        self.inspect(frame,b"<")
        return json.loads(frame, object_pairs_hook=unique)

    def route(self, label, n):
        item = self.read()
        require(set(item) == {"route","items"} and item["route"] == label, "route")
        require(isinstance(item["items"],list) and len(item["items"]) == n, "batch length")
        return item["items"]

    def close(self, clean):
        try:
            if clean:
                self.send(None)
                self.proc.stdin.close()
                require(self.proc.wait(10) == 0, "gateway exit")
                require(self.q.get(timeout=5) == b"", "unexpected output")
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
            self.proc.stdout.close()
        return dict(self.info, frames=self.frames, bytes=self.size, stream_sha256=self.trace.hexdigest(),
                    positive_controls=self.positive, exact_field_pattern_hits=self.hits, exit=self.proc.returncode)


def exchange(channel, roles, adapters, batch, interrupted=False):
    """Fixed routing only. The remote gateway selects neither a host path nor an operation."""
    n = len(batch)
    require(n == len(adapters) and n in (1,2), "adapter count")
    channel.send(batch)
    votes = [{} for _ in batch]
    for label, worker in roles.items():
        reqs = channel.route(label, n)
        answer = []
        for i, req in enumerate(reqs):
            worker.send(req)
            result = worker.read()
            votes[i][label] = result["vote"]
            answer.append(result)
        channel.send(answer)
    requests = channel.route("source", n)
    for worker, req in zip(adapters, requests, strict=True):
        worker.send(req)
    reports, responses = [], []
    for worker in adapters:
        try:
            envelope, meter = worker.read()
        except (EOFError, BrokenPipeError):
            if not interrupted:
                raise
            envelope, meter = None, None
        reports.append(meter)
        responses.append(envelope)
    channel.send(responses)
    receipt = channel.read()
    require(receipt == {"route":"deliver","items":responses,"decisions":votes}, "unexpected relay output")
    return list(zip(requests, votes, receipt["items"], reports, strict=True))
