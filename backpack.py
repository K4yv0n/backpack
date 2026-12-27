#!/usr/bin/env python3
"""Backpack: one folder for all your AI agents, kept in a cloud you already own.

Plain files on your disk, plain files in your cloud. Python 3.9+, no dependencies.
"""
import argparse
import contextlib
import datetime
import fcntl
import getpass
import glob
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import sys
import threading
import time
import unicodedata
import urllib.parse
import uuid
import xml.etree.ElementTree as ElementTree
from concurrent.futures import ThreadPoolExecutor

VERSION = "0.1.0"
MARKER = "backpack-store.txt"  # not a dotfile, because some desktop apps skip those
TRASH = ".backpack-trash"
MAX_BYTES = 100 * 1024 * 1024
WORKERS = 16
HOLD_DELETES_OVER = 20

IGNORED_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", TRASH}
IGNORED_FILES = {".DS_Store", "Thumbs.db", MARKER, "Icon\r"}
SECRET_NAME = re.compile(
    r"^(\.env(\..*)?|\.netrc|\.npmrc|\.pypirc|id_(rsa|dsa|ecdsa|ed25519)|credentials(\.json)?|auth\.json|.*\.(pem|key|p12|pfx))$",
    re.IGNORECASE)
SECRET_TEXT = re.compile(
    rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}"
    rb"|\bgithub_pat_[A-Za-z0-9_]{30,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{35}|\bntn_[A-Za-z0-9]{30,}")


class BackpackError(Exception):
    """Something the person can fix. Shown without a traceback."""


class Stale(Exception):
    """The cloud copy changed since we last looked, so the write was refused."""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def home():
    return os.path.expanduser(os.environ.get("BACKPACK_HOME", "~/.backpack"))


def write_atomic(path, data, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temp = os.path.join(os.path.dirname(path), ".backpack-tmp-" + uuid.uuid4().hex)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        with os.fdopen(os.open(temp, flags, 0o666 if mode is None else mode), "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is None and os.path.exists(path):
            os.chmod(temp, os.stat(path).st_mode & 0o777)
        os.replace(temp, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)


def ignored(rel):
    parts = rel.split("/")
    return (any(p in IGNORED_DIRS for p in parts[:-1]) or parts[-1] in IGNORED_FILES
            or parts[-1].startswith(".backpack-tmp-"))


def safe_rel(rel):
    """True when a name from the cloud is safe to write inside the local folder."""
    if not rel or rel.startswith("/") or "\\" in rel or any(ord(c) < 32 for c in rel):
        return False
    return all(p not in ("", ".", "..") for p in rel.split("/")) and not ignored(rel)


def secret_reason(rel, data):
    if SECRET_NAME.match(rel.rsplit("/", 1)[-1]):
        return "looks like a secrets file"
    if SECRET_TEXT.search(data):
        return "has something that looks like a key"
    return None


# ---------------------------------------------------------------- clouds

class FolderStore:
    """Any cloud with a desktop app: Dropbox, Google Drive, Box, OneDrive, iCloud."""

    def __init__(self, conf):
        self.base = os.path.expanduser(conf["path"])
        self.cache = {}

    def _path(self, rel):
        return os.path.join(self.base, *rel.split("/"))

    def _tag(self, rel):
        path = self._path(rel)
        try:
            info = os.stat(path)
            key = (info.st_size, info.st_mtime_ns, info.st_ino)
            if self.cache.get(rel, (None,))[0] != key:
                with open(path, "rb") as handle:
                    self.cache[rel] = (key, sha(handle.read()))
            return self.cache[rel][1]
        except FileNotFoundError:
            return None

    def list(self):
        found = {}
        for folder, dirs, files in os.walk(self.base):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not os.path.islink(os.path.join(folder, d))]
            for name in files:
                rel = os.path.relpath(os.path.join(folder, name), self.base).replace(os.sep, "/")
                path = os.path.join(folder, name)
                if not ignored(rel) and not os.path.islink(path) and os.path.getsize(path) <= MAX_BYTES:
                    tag = self._tag(rel)
                    if tag:
                        found[rel] = tag
        return found

    def get(self, rel):
        try:
            with open(self._path(rel), "rb") as handle:
                data = handle.read()
        except FileNotFoundError:
            raise Stale(rel)
        return data, sha(data)

    def put(self, rel, data, expect):
        if self._tag(rel) != expect:
            raise Stale(rel)
        write_atomic(self._path(rel), data)
        return sha(data)

    def delete(self, rel, expect):
        if self._tag(rel) != expect:
            raise Stale(rel)
        target = os.path.join(self.base, TRASH, stamp(), *rel.split("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        os.replace(self._path(rel), target)

    def erase(self, rel):
        os.unlink(self._path(rel))

    def read_marker(self):
        try:
            with open(os.path.join(self.base, MARKER), encoding="utf-8") as handle:
                return handle.read().strip()
        except FileNotFoundError:
            return None

    def write_marker(self, value):
        write_atomic(os.path.join(self.base, MARKER), value.encode())

    def probe(self):
        os.makedirs(self.base, exist_ok=True)
        return True


def sign_v4(method, host, path, query, headers, payload_hash, key, secret, region, amz_date, service="s3"):
    """AWS Signature Version 4. Returns the Authorization header."""
    headers = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    headers["host"] = host
    names = ";".join(sorted(headers))
    encode = lambda text: urllib.parse.quote(str(text), safe="-_.~")
    canonical = "\n".join([
        method, urllib.parse.quote(path, safe="/-_.~"),
        "&".join(f"{encode(k)}={encode(v)}" for k, v in sorted(query.items())),
        "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)), names, payload_hash])
    scope = f"{amz_date[:8]}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, sha(canonical.encode())])
    signing = ("AWS4" + secret).encode()
    for part in (amz_date[:8], region, service, "aws4_request"):
        signing = hmac.new(signing, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(signing, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={key}/{scope}, SignedHeaders={names}, Signature={signature}"


class S3Store:
    """Cloudflare R2, Amazon S3, Backblaze B2, Tigris and anything else that speaks S3."""

    def __init__(self, conf):
        self.conf = conf
        url = urllib.parse.urlsplit(conf["endpoint"])
        if url.scheme != "https" and url.hostname not in ("127.0.0.1", "localhost"):
            raise BackpackError("The cloud address has to start with https://")
        self.secure, self.host = url.scheme == "https", url.netloc
        self.prefix = conf.get("prefix", "backpack").strip("/") + "/"
        self.key = os.environ.get("BACKPACK_KEY") or conf.get("key")
        self.secret = os.environ.get("BACKPACK_SECRET") or conf.get("secret")
        if not self.key or not self.secret:
            raise BackpackError("No access key found. Run backpack setup again, or set BACKPACK_KEY and BACKPACK_SECRET.")
        self.idle = []  # open connections, reused across files and rounds

    def _request(self, method, name, query=None, body=b"", headers=None, ok=(200, 204)):
        query, headers = query or {}, dict(headers or {})
        path = "/" + self.conf["bucket"] + ("/" + name if name else "")
        for attempt in range(5):
            now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            digest = sha(body)
            sent = {**headers, "x-amz-date": now, "x-amz-content-sha256": digest}
            sent["Authorization"] = sign_v4(method, self.host, path, query, sent, digest, self.key, self.secret,
                                            self.conf.get("region", "auto"), now)
            target = urllib.parse.quote(path, safe="/-_.~")
            if query:
                target += "?" + urllib.parse.urlencode(sorted(query.items()), quote_via=urllib.parse.quote, safe="-_.~")
            try:
                connection = self.idle.pop()
            except IndexError:
                kind = http.client.HTTPSConnection if self.secure else http.client.HTTPConnection
                connection = kind(self.host, timeout=60)
            try:
                connection.request(method, target, body=body, headers=sent)
                reply = connection.getresponse()
                data = reply.read()
                self.idle.append(connection)
            except (OSError, http.client.HTTPException) as error:
                connection.close()
                self.idle.clear()  # the others are probably dead too, for example after sleep
                if attempt == 4:
                    raise BackpackError(f"Can't reach {self.host}: {error}")
                time.sleep(0.3 * 2 ** attempt)
                continue
            if reply.status in (429, 500, 502, 503, 504) and attempt < 4:
                time.sleep(min(float(reply.getheader("Retry-After") or 0.3 * 2 ** attempt), 30))
                continue
            if reply.status in ok:
                return reply, data
            if reply.status in (409, 412):
                raise Stale(name)
            if reply.status == 404 and name:
                raise FileNotFoundError(name)
            code = re.search(rb"<Code>([^<]+)</Code>", data)
            raise BackpackError(f"{self.host} said {reply.status} {code.group(1).decode() if code else ''}".strip())

    def list(self):
        found, token = {}, None
        while True:
            query = {"list-type": "2", "prefix": self.prefix}
            if token:
                query["continuation-token"] = token
            tree = ElementTree.fromstring(self._request("GET", "", query)[1])
            space = tree.tag[:tree.tag.index("}") + 1] if tree.tag.startswith("{") else ""
            for item in tree.iter(space + "Contents"):
                rel = item.findtext(space + "Key")[len(self.prefix):]
                if rel and not rel.endswith("/") and not ignored(rel) \
                        and int(item.findtext(space + "Size") or 0) <= MAX_BYTES:
                    found[rel] = item.findtext(space + "ETag").strip('"')
            token = tree.findtext(space + "NextContinuationToken")
            if not token:
                return found

    def get(self, rel):
        try:
            reply, data = self._request("GET", self.prefix + rel)
        except FileNotFoundError:
            raise Stale(rel)
        return data, reply.getheader("ETag").strip('"')

    def _head(self, rel):
        try:
            return self._request("HEAD", self.prefix + rel)[0].getheader("ETag").strip('"')
        except FileNotFoundError:
            return None

    def put(self, rel, data, expect):
        if not self.conf.get("safe_writes", True) and self._head(rel) != expect:
            raise Stale(rel)
        guard = {}
        if self.conf.get("safe_writes", True):
            guard = {"If-None-Match": "*"} if expect is None else {"If-Match": f'"{expect}"'}
        try:
            return self._request("PUT", self.prefix + rel, body=data, headers=guard)[0].getheader("ETag").strip('"')
        except FileNotFoundError:
            raise Stale(rel)

    def delete(self, rel, expect):
        data, tag = self.get(rel)
        if tag != expect:
            raise Stale(rel)
        self._request("PUT", f"{self.prefix}{TRASH}/{stamp()}/{rel}", body=data)
        self._request("DELETE", self.prefix + rel)

    def erase(self, rel):
        self._request("DELETE", self.prefix + rel)

    def read_marker(self):
        try:
            return self._request("GET", self.prefix + MARKER)[1].decode().strip()
        except FileNotFoundError:
            return None

    def write_marker(self, value):
        self._request("PUT", self.prefix + MARKER, body=value.encode())

    def probe(self):
        """Checks the keys work, and whether this cloud really refuses an unsafe overwrite."""
        name = f"{self.prefix}{TRASH}/probe-{uuid.uuid4().hex}"
        self._request("PUT", name, body=b"1", headers={"If-None-Match": "*"})
        try:
            self._request("PUT", name, body=b"2", headers={"If-None-Match": "*"})
            safe = False
        except Stale:
            safe = True
        self._request("DELETE", name)
        return safe


def open_store(conf):
    return {"folder": FolderStore, "s3": S3Store}[conf["type"]](conf)


# ---------------------------------------------------------------- sync

def stamp():
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")


class Backpack:
    def __init__(self, conf, store=None):
        self.conf, self.root = conf, os.path.realpath(os.path.expanduser(conf["root"]))
        self.store = store or open_store(conf["store"])
        self.state_path = os.path.join(home(), "state.json")
        self.seen = {}

    @classmethod
    def load(cls):
        try:
            with open(os.path.join(home(), "config.json"), encoding="utf-8") as handle:
                return cls(json.load(handle))
        except FileNotFoundError:
            raise BackpackError("Nothing is connected yet. Start with: backpack setup")

    def path(self, rel):
        path = os.path.join(self.root, *rel.split("/"))
        if os.path.commonpath([self.root, os.path.realpath(os.path.dirname(path))]) != self.root:
            raise BackpackError(f"{rel} points outside the folder")
        return path

    def fingerprint(self):
        marks = []
        for folder, dirs, files in os.walk(self.root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            for name in sorted(files):
                with contextlib.suppress(OSError):
                    info = os.lstat(os.path.join(folder, name))
                    marks.append((folder, name, info.st_size, info.st_mtime_ns))
        return hash(tuple(marks))

    def scan(self):
        """Local files as {name: hash}, plus the ones held back and why."""
        found, held = {}, {}
        for folder, dirs, files in os.walk(self.root):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for name in files:
                path = os.path.join(folder, name)
                rel = unicodedata.normalize("NFC", os.path.relpath(path, self.root).replace(os.sep, "/"))
                if ignored(rel):
                    continue
                if os.path.islink(path):
                    held[rel] = "is a link"
                    continue
                try:
                    info = os.stat(path)
                    key = (info.st_size, info.st_mtime_ns, info.st_ino)
                    if self.seen.get(rel, (None,))[0] != key:
                        if info.st_size > MAX_BYTES:
                            self.seen[rel] = (key, None, "is over 100 MB")
                        else:
                            with open(path, "rb") as handle:
                                data = handle.read()
                            self.seen[rel] = (key, sha(data), secret_reason(rel, data))
                    _, digest, reason = self.seen[rel]
                except FileNotFoundError:
                    continue
                except OSError as error:
                    held[rel] = f"can't be read ({error.strerror})"
                    continue
                if reason:
                    held[rel] = reason
                else:
                    found[rel] = digest
        return found, held

    def local_hash(self, rel):
        try:
            with open(self.path(rel), "rb") as handle:
                return sha(handle.read())
        except FileNotFoundError:
            return None

    def sync(self, confirm_deletes=False):
        os.makedirs(home(), exist_ok=True)
        with open(os.path.join(home(), "lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            report = self._pass(confirm_deletes)
            if report["conflicts"] or report["retry"]:
                again = self._pass(confirm_deletes)
                for name in ("up", "down", "removed", "conflicts"):
                    report[name] += again[name]
                report.update({name: again[name] for name in ("retry", "held", "waiting")})
            return report

    def _pass(self, confirm_deletes):
        report = {n: [] for n in ("up", "down", "removed", "conflicts", "retry", "waiting")}
        report["held"] = {}
        # An unplugged or signed-out cloud looks empty. Without this check, empty would read as "delete everything".
        if self.store.read_marker() != self.conf["store_id"]:
            raise BackpackError("Your cloud folder isn't there or isn't the one you connected. Nothing was changed. "
                             "If the cloud is signed in and working, run backpack setup again.")
        try:
            with open(self.state_path, encoding="utf-8") as handle:
                state = json.load(handle)
        except FileNotFoundError:
            state = {}
        if state.get("store_id") != self.conf["store_id"] or state.get("root") != self.root:
            state = {"store_id": self.conf["store_id"], "root": self.root, "files": {}}
        if not os.path.isdir(self.root):
            if state["files"]:
                raise BackpackError(f"{self.root} is missing. Nothing was changed.")
            os.makedirs(self.root)
        base = state["files"]
        local, held = self.scan()
        remote = self.store.list()
        report["held"] = dict(held)
        lowered = {}
        for rel in sorted(remote):
            twin = lowered.setdefault(rel.lower(), rel)
            if not safe_rel(rel):
                report["held"][rel] = "has an unsafe name in the cloud"
            elif twin != rel:
                report["held"][rel] = f"differs from {twin} only by capital letters"
        jobs, removals = [], []
        for rel in sorted(set(local) | set(remote) | set(base)):
            if rel in report["held"]:
                continue
            mine, theirs, old = local.get(rel), remote.get(rel), base.get(rel)
            changed_here = mine != (old or {}).get("hash")
            changed_there = theirs != (old or {}).get("tag")
            if mine and theirs:
                if not changed_here and not changed_there:
                    continue
                if old and not changed_there:
                    jobs.append((self._upload, rel, theirs))
                elif old and not changed_here:
                    jobs.append((self._download, rel, mine))
                else:
                    jobs.append((self._both, rel, mine))
            elif mine:
                if old and not changed_here:
                    removals.append((self._remove_here, rel, mine))
                else:
                    jobs.append((self._upload, rel, None))
            elif theirs:
                if old and not changed_there:
                    removals.append((self._remove_there, rel, theirs))
                else:
                    jobs.append((self._download, rel, None))
            else:
                base.pop(rel, None)
        if len(removals) > HOLD_DELETES_OVER and not confirm_deletes:
            report["waiting"] = [rel for _, rel, _ in removals]
        else:
            jobs += removals
        guard = threading.Lock()
        failure = []

        def run(job):
            action, rel, extra = job
            try:
                kind, entry = action(rel, extra)
                with guard:
                    if entry:
                        base[rel] = entry
                    else:
                        base.pop(rel, None)
                    if kind:
                        report[kind].append(rel)
            except Stale:
                with guard:
                    report["retry"].append(rel)
            except (BackpackError, OSError) as error:
                with guard:
                    failure.append(f"{rel}: {error}")

        try:
            with ThreadPoolExecutor(WORKERS) as pool:
                list(pool.map(run, jobs))
        finally:
            write_atomic(self.state_path, json.dumps(state, ensure_ascii=False).encode())
        if failure:
            raise BackpackError(f"{len(failure)} file(s) didn't sync. First one: {failure[0]}")
        return report

    def _upload(self, rel, expect):
        try:
            with open(self.path(rel), "rb") as handle:
                data = handle.read()
        except FileNotFoundError:
            raise Stale(rel)
        if secret_reason(rel, data):
            raise Stale(rel)
        return "up", {"hash": sha(data), "tag": self.store.put(rel, data, expect)}

    def _download(self, rel, expect_local):
        data, tag = self.store.get(rel)
        if self.local_hash(rel) != expect_local:
            raise Stale(rel)
        write_atomic(self.path(rel), data)
        return "down", {"hash": sha(data), "tag": tag}

    def _both(self, rel, mine):
        data, tag = self.store.get(rel)
        if sha(data) == mine:
            return None, {"hash": mine, "tag": tag}
        path = self.path(rel)
        with open(path, "rb") as handle:
            ours = handle.read()
        if sha(ours) != mine:
            raise Stale(rel)
        stem, extension = os.path.splitext(path)
        host = re.sub(r"[^A-Za-z0-9-]", "-", socket.gethostname().split(".")[0])
        write_atomic(f"{stem}.conflict-{host}-{stamp()}-{uuid.uuid4().hex[:4]}{extension}", ours)
        write_atomic(path, data)
        return "conflicts", {"hash": sha(data), "tag": tag}

    def _remove_here(self, rel, mine):
        if self.local_hash(rel) != mine:
            raise Stale(rel)
        target = os.path.join(home(), "trash", stamp(), *rel.split("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(self.path(rel), "rb") as handle:
            write_atomic(target, handle.read())
        os.unlink(self.path(rel))
        return "removed", None

    def _remove_there(self, rel, tag):
        if self.local_hash(rel) is not None:
            raise Stale(rel)
        self.store.delete(rel, tag)
        return "removed", None

    # ------------------------------------------------------------ handoffs

    def handoff(self, title, body):
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:50] or "handoff"
        rel = f"handoffs/{stamp()}-{slug}.md"
        write_atomic(self.path(rel), f"# {title}\n\n{body.strip()}\n".encode())
        return rel

    def latest_handoff(self):
        found = sorted(f for f in glob.glob(os.path.join(self.root, "handoffs", "*.md")) if ".conflict-" not in f)
        if not found:
            raise BackpackError("No handoffs yet.")
        with open(found[-1], encoding="utf-8") as handle:
            return os.path.relpath(found[-1], self.root), handle.read()


# ---------------------------------------------------------------- MCP server

def tool(name, description, required=(), **props):
    return {"name": name, "description": description, "inputSchema": {
        "type": "object", "properties": {k: {"type": "string", "description": v} for k, v in props.items()},
        "required": list(required)}}


TOOLS = [
    tool("list_files", "List files in the shared folder.", folder="Only this subfolder, for example skills"),
    tool("read_file", "Read a shared file. Returns its text and its version.", ["path"], path="File path"),
    tool("write_file", "Write a shared file. To change a file that exists, pass the version read_file gave you. "
         "An old version is refused, so you never overwrite another agent's work.",
         ["path", "text"], path="File path", text="The whole new text", version="Version from read_file"),
    tool("search", "Find lines that contain some text, in every shared file.", ["text"], text="Text to look for"),
    tool("handoff", "Leave a handoff for the next agent: goal, what is done, what is next, files touched, decisions.",
         ["title", "body"], title="Short title", body="The handoff, in markdown"),
    tool("pickup", "Get the latest handoff so you can continue the work."),
]


def call_tool(backpack, name, args):
    def rel_arg():
        rel = args["path"].strip()
        if not safe_rel(rel):
            raise BackpackError("That path isn't allowed")
        return rel
    if name == "list_files":
        folder = args.get("folder", "").strip("/")
        return "\n".join(sorted(r for r in backpack.scan()[0] if not folder or r.startswith(folder + "/"))) or "No files."
    if name == "read_file":
        rel = rel_arg()
        if rel not in backpack.scan()[0]:
            raise BackpackError("No shared file at that path")
        with open(backpack.path(rel), "rb") as handle:
            data = handle.read()
        return f"version: {sha(data)}\n\n{data.decode('utf-8', 'replace')}"
    if name == "write_file":
        rel, data = rel_arg(), args["text"].encode()
        if secret_reason(rel, data):
            raise BackpackError("Refused: that " + secret_reason(rel, data))
        with open(os.path.join(home(), "lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if os.path.islink(backpack.path(rel)) or backpack.local_hash(rel) != (args.get("version") or None):
                raise BackpackError("Refused: this file exists or changed since you read it. Read it again first.")
            write_atomic(backpack.path(rel), data)
        backpack.sync()
        return f"Saved. version: {sha(data)}"
    if name == "search":
        needle, hits = args["text"].lower(), []
        for rel in sorted(backpack.scan()[0]):
            with open(backpack.path(rel), "rb") as handle:
                data = handle.read()
            if b"\0" in data[:4096]:
                continue
            for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
                if needle in line.lower():
                    hits.append(f"{rel}:{number}: {line.strip()[:200]}")
                    if len(hits) == 100:
                        return "\n".join(hits)
        return "\n".join(hits) or "Nothing found."
    if name == "handoff":
        if secret_reason("handoff.md", (args["title"] + args["body"]).encode()):
            raise BackpackError("Refused: that has something that looks like a key")
        rel = backpack.handoff(args["title"], args["body"])
        backpack.sync()
        return f"Saved {rel}"
    if name == "pickup":
        backpack.sync()
        rel, text = backpack.latest_handoff()
        return f"{rel}\n\n{text}"
    raise BackpackError(f"No tool called {name}")


def serve_mcp(backpack):
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict) or "id" not in message:
            continue
        method, params, reply = message.get("method"), message.get("params") or {}, {"jsonrpc": "2.0", "id": message["id"]}
        if method == "initialize":
            reply["result"] = {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                               "capabilities": {"tools": {}}, "serverInfo": {"name": "backpack", "version": VERSION}}
        elif method == "ping":
            reply["result"] = {}
        elif method == "tools/list":
            reply["result"] = {"tools": TOOLS}
        elif method == "tools/call":
            try:
                text, bad = call_tool(backpack, params.get("name"), params.get("arguments") or {}), False
            except KeyError as error:
                text, bad = f"Missing {error}", True
            except (BackpackError, OSError) as error:
                text, bad = str(error), True
            reply["result"] = {"content": [{"type": "text", "text": text}], "isError": bad}
        else:
            reply["error"] = {"code": -32601, "message": f"Unknown method {method}"}
        print(json.dumps(reply), flush=True)


# ---------------------------------------------------------------- commands

DESKTOP = {
    "dropbox": ["~/Library/CloudStorage/Dropbox*", "~/Dropbox"],
    "gdrive": ["~/Library/CloudStorage/GoogleDrive-*/My Drive"],
    "box": ["~/Library/CloudStorage/Box-*", "~/Box"],
    "onedrive": ["~/Library/CloudStorage/OneDrive-*", "~/OneDrive"],
    "icloud": ["~/Library/Mobile Documents/com~apple~CloudDocs"],
}

GUIDE = """# Shared context

Every agent on this machine shares this folder. Read this first.

- `memory/` is what we know: preferences, decisions, facts. Read what fits the job. One fact per file.
- `skills/` is how we do things. Each skill is a folder with a SKILL.md.
- `handoffs/` is where work gets passed on. Read the newest one before you continue someone's work.

Before you stop, leave a handoff: the goal, what's done, what's next, which files you touched, what was decided.
Never put passwords or keys in here.
"""


def store_conf(args):
    if args.cloud in DESKTOP or args.cloud == "folder":
        if args.cloud == "folder":
            if not args.path:
                raise BackpackError("Add --path with the cloud folder to use")
            spot = os.path.expanduser(args.path)
        else:
            found = desktop_folders(args.cloud)
            if not found:
                raise BackpackError(f"Can't find a {args.cloud} folder here. Install its app, or use: folder --path")
            if len(found) > 1:
                raise BackpackError("Found more than one. Pick one with folder --path:\n  " + "\n  ".join(found))
            spot = os.path.join(found[0], "Backpack")
        if not os.path.isdir(os.path.dirname(os.path.abspath(spot))):
            raise BackpackError(f"{os.path.dirname(spot)} doesn't exist")
        return {"type": "folder", "path": os.path.abspath(spot)}
    endpoints = {"r2": "https://{account}.r2.cloudflarestorage.com", "s3": "https://s3.{region}.amazonaws.com",
                 "b2": "https://s3.{region}.backblazeb2.com", "tigris": "https://t3.storage.dev"}
    region = args.region or {"s3": "us-east-1"}.get(args.cloud, "auto")
    if not args.bucket:
        raise BackpackError("Add --bucket")
    if args.cloud == "r2" and not (args.account or args.endpoint):
        raise BackpackError("Add --account with your Cloudflare account ID")
    if args.cloud == "b2" and not args.region:
        raise BackpackError("Add --region, for example us-west-004")
    endpoint = args.endpoint or endpoints[args.cloud].format(account=args.account, region=region)
    conf = {"type": "s3", "endpoint": endpoint, "bucket": args.bucket, "region": region, "prefix": args.prefix}
    if not os.environ.get("BACKPACK_KEY"):
        conf["key"] = input("Access key ID: ").strip()
        conf["secret"] = getpass.getpass("Secret access key (hidden): ").strip()
    return conf


def check(store):
    """Proves a real cloud does what Backpack needs. Leaves nothing behind."""
    rel, good = f"backpack-check-{uuid.uuid4().hex[:8]}.md", True

    def step(label, action):
        nonlocal good
        begin = time.time()
        try:
            result = action()
        except (BackpackError, OSError) as error:
            result, label = False, f"{label} ({error})"
        except Stale:
            result, label = False, f"{label} (the file changed by itself)"
        good = good and bool(result)
        print(f"  {'ok  ' if result else 'FAIL'} {label}, {time.time() - begin:.2f}s")
        return result

    def refused():
        try:
            store.put(rel, b"old", "0" * 32)
        except Stale:
            return True
        return False

    tag = step("save a file", lambda: store.put(rel, "one é\n".encode(), None))
    if tag:
        step("read it back exactly", lambda: store.get(rel) == ("one é\n".encode(), tag))
        step("find it in the list", lambda: store.list().get(rel) == tag)
        step("refuse a save based on an old copy", refused)
        step("save a new version", lambda: store.put(rel, b"two\n", tag))
        step("read the new version", lambda: store.get(rel)[0] == b"two\n")
        step("clean up", lambda: store.erase(rel) or rel not in store.list())
    if isinstance(store, FolderStore):
        print("  Your cloud's own app does the uploading. Open the Backpack folder on your phone or on the\n"
              "  cloud's website and make sure AGENTS.md is there.")
    return good


CHOICES = [
    ("gdrive", "Google Drive", None), ("dropbox", "Dropbox", None), ("icloud", "iCloud Drive", None),
    ("onedrive", "OneDrive", None), ("box", "Box", None),
    ("r2", "Cloudflare R2", """  1. Open https://dash.cloudflare.com/?to=/:account/r2/overview and turn on R2. It asks for billing details,
     even for the free 10 GB.
  2. Create a bucket.
  3. Under Account Details, next to API Tokens, choose Manage, then create a token.
     Pick "Object Read & Write" and limit it to that one bucket.
  4. Your account ID is on the same page."""),
    ("s3", "Amazon S3", """  1. Create a bucket: https://docs.aws.amazon.com/AmazonS3/latest/userguide/create-bucket-overview.html
  2. Create an access key: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
     Give it read, write, list and delete on that one bucket only."""),
    ("b2", "Backblaze B2", """  1. Create a private bucket. Its region is in the endpoint, like us-west-004.
  2. Create an application key for that one bucket:
     https://www.backblaze.com/docs/cloud-storage-create-and-manage-app-keys"""),
    ("tigris", "Tigris", """  1. Create a bucket.
  2. Create an access key with Editor access to that one bucket: https://www.tigrisdata.com/docs/iam/manage-access-key/"""),
]


def desktop_folders(cloud):
    return [p for pattern in DESKTOP[cloud] for p in sorted(glob.glob(os.path.expanduser(pattern))) if os.path.isdir(p)]


def ask(question, default=None):
    try:
        answer = input(f"{question}{f' [{default}]' if default else ''}: ").strip()
    except EOFError:
        raise BackpackError("Setup needs you to answer questions. Run backpack setup in your own terminal.")
    return answer or default or ask(question)


def setup(args):
    print("Which cloud do you want to use? Your files stay in your own account.\n")
    for number, (cloud, label, steps) in enumerate(CHOICES, 1):
        note = "needs a bucket and a key" if steps else ("found on this computer" if desktop_folders(cloud) else "app not found here")
        print(f"  {number}. {label} ({note})")
    print(f"  {len(CHOICES) + 1}. Something else (any synced folder, or any S3 storage)\n")
    picked = ask("Number")
    if not picked.isdigit() or not 1 <= int(picked) <= len(CHOICES) + 1:
        raise BackpackError(f"Pick a number from 1 to {len(CHOICES) + 1}")
    if int(picked) > len(CHOICES):
        where = ask("A folder path, or an https:// address")
        if where.startswith("http"):
            args.cloud, args.endpoint, args.bucket = "s3", where.rstrip("/"), ask("Bucket name")
            args.region = ask("Region", "auto")
        else:
            args.cloud, args.path = "folder", where
    else:
        args.cloud, label, steps = CHOICES[int(picked) - 1]
        if steps:
            print(f"\n{label} setup:\n{steps}\n")
            args.bucket = ask("Bucket name")
            if args.cloud == "r2":
                args.account = ask("Account ID")
            elif args.cloud in ("s3", "b2"):
                args.region = ask("Region", "us-east-1" if args.cloud == "s3" else None)
        else:
            found = desktop_folders(args.cloud)
            if not found:
                raise BackpackError(f"Install the {label} desktop app and sign in, then run backpack setup again.")
            if len(found) > 1:
                print()
                for number, spot in enumerate(found, 1):
                    print(f"  {number}. {spot}")
                choice = ask("Which account")
                if not choice.isdigit() or not 1 <= int(choice) <= len(found):
                    raise BackpackError("Pick one of those numbers")
                found = [found[int(choice) - 1]]
            args.cloud, args.path = "folder", os.path.join(found[0], "Backpack")
    args.folder = ask("Your shared folder on this computer", args.folder)
    connect(args)
    print("\nChecking your cloud:")
    if not check(Backpack.load().store):
        raise BackpackError("Your cloud is connected, but a check failed. Don't rely on it yet.")
    print("""
You're set. Next:
  backpack link                              share your skills with Claude Code and Codex
  backpack watch                             keep syncing while it runs
  claude mcp add backpack -- backpack mcp       let Claude Code use it directly
  codex mcp add backpack -- backpack mcp        let Codex use it directly

On your other computer, install Backpack, run backpack setup and pick the same cloud.""")


def connect(args):
    root = os.path.realpath(os.path.expanduser(args.folder))
    conf = store_conf(args)
    if conf["type"] == "folder":
        there = os.path.realpath(conf["path"])
        if os.path.commonpath([root, there]) in (root, there):
            raise BackpackError("The shared folder and the cloud folder can't be inside each other")
    store = open_store(conf)
    conf["safe_writes"] = store.probe()
    store_id = store.read_marker()
    joined = bool(store_id)
    if not store_id:
        store_id = uuid.uuid4().hex
        store.write_marker(store_id)
    os.makedirs(home(), exist_ok=True)
    os.chmod(home(), 0o700)  # keys, trash and state are for this user only
    write_atomic(os.path.join(home(), "config.json"),
                 json.dumps({"root": root, "store": conf, "store_id": store_id}, indent=2).encode(), 0o600)
    for name in ("memory", "skills", "handoffs"):
        os.makedirs(os.path.join(root, name), exist_ok=True)
    backpack = Backpack.load()
    if not joined and not os.path.exists(os.path.join(root, "AGENTS.md")):
        write_atomic(os.path.join(root, "AGENTS.md"), GUIDE.encode())
    print(f"{'Joined' if joined else 'Connected'}. Your shared folder is {root}")
    if not conf["safe_writes"]:
        print("Heads up: this cloud doesn't lock overwrites, so two saves in the same second can still clash.")
    show(backpack.sync())


def show(report, quiet=False):
    labels = [("up", "sent"), ("down", "received"), ("removed", "removed"), ("conflicts", "clashed, kept both")]
    parts = [f"{len(report[key])} {label}" for key, label in labels if report[key]]
    if parts or not quiet:
        print(time.strftime("%H:%M:%S"), ", ".join(parts) or "Everything is in sync")
    if not quiet:
        for rel, reason in sorted(report["held"].items()):
            print(f"  held back: {rel} {reason}")
    if report["waiting"]:
        print(f"  {len(report['waiting'])} deletes are waiting. If you meant it: backpack sync --confirm-deletes")


def watch(backpack, every):
    print(f"Watching {backpack.root}. Stop with Ctrl+C.")
    last_mark, last_sync = None, 0.0
    while True:
        mark = backpack.fingerprint()
        if mark != last_mark or time.time() - last_sync >= every:
            time.sleep(0.5)
            if backpack.fingerprint() == mark:
                try:
                    show(backpack.sync(), quiet=True)
                except BackpackError as error:
                    print(time.strftime("%H:%M:%S"), error)
                last_mark, last_sync = backpack.fingerprint(), time.time()
        time.sleep(1)


def link(backpack):
    """Makes every shared skill show up in Claude Code and Codex. Never replaces anything."""
    for skill in sorted(glob.glob(os.path.join(backpack.root, "skills", "*", "SKILL.md"))):
        source = os.path.dirname(skill)
        for agent in ("~/.claude", "~/.codex"):
            if not os.path.isdir(os.path.expanduser(agent)):
                continue
            target = os.path.join(os.path.expanduser(agent), "skills", os.path.basename(source))
            if os.path.lexists(target):
                same = os.path.realpath(target) == os.path.realpath(source)
                print(f"{'already linked' if same else 'left alone, one exists'}: {target}")
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                os.symlink(source, target)
                print(f"linked: {target}")
    print(f"\nAdd this line to ~/.claude/CLAUDE.md and ~/.codex/AGENTS.md:\n\n"
          f"Shared context lives in {backpack.root}. Read {backpack.root}/AGENTS.md at the start of real work.")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="backpack", description="One folder for all your AI agents, in a cloud you own.")
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True)
    ste = commands.add_parser("setup", help="start here: pick your cloud and get it working")
    con = commands.add_parser("connect", help="connect a cloud without the questions")
    con.add_argument("cloud", choices=["r2", "s3", "b2", "tigris", *DESKTOP, "folder"])
    for part in (ste, con):
        part.add_argument("--folder", default="~/backpack", help="your shared folder (default ~/backpack)")
        for flag in ("bucket", "account", "region", "endpoint", "path"):
            part.add_argument("--" + flag)
        part.add_argument("--prefix", default="backpack")
    commands.add_parser("check", help="test that your cloud works")
    syn = commands.add_parser("sync", help="sync once")
    syn.add_argument("--confirm-deletes", action="store_true")
    wat = commands.add_parser("watch", help="keep syncing")
    wat.add_argument("--every", type=int, default=15, help="seconds between cloud checks (default 15)")
    commands.add_parser("link", help="share your skills with Claude Code and Codex")
    han = commands.add_parser("handoff", help="leave a handoff (text comes from stdin)")
    han.add_argument("title")
    commands.add_parser("pickup", help="print the latest handoff")
    commands.add_parser("mcp", help="run as an MCP server")
    args = parser.parse_args(argv)
    try:
        if args.command in ("connect", "setup"):
            (connect if args.command == "connect" else setup)(args)
            return 0
        backpack = Backpack.load()
        if args.command == "sync":
            show(backpack.sync(args.confirm_deletes))
        elif args.command == "watch":
            watch(backpack, max(args.every, 2))
        elif args.command == "link":
            link(backpack)
        elif args.command == "check":
            print("Checking your cloud:")
            return 0 if check(backpack.store) else 1
        elif args.command == "handoff":
            print("Saved", backpack.handoff(args.title, sys.stdin.read()))
            show(backpack.sync())
        elif args.command == "pickup":
            backpack.sync()
            print("\n\n".join(backpack.latest_handoff()))
        elif args.command == "mcp":
            serve_mcp(backpack)
    except (BackpackError, OSError) as error:
        print(f"backpack: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
