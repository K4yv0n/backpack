import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
import backpack  # noqa: E402
import fake_s3  # noqa: E402


class Machine:
    def __init__(self, base, name, connect):
        self.home, self.root = os.path.join(base, name, "home"), os.path.join(base, name, "files")
        self.args = connect + ["--folder", self.root]
        assert self.run(*self.args)[0] == 0, self.out

    def run(self, *args):
        os.environ["BACKPACK_HOME"] = self.home
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = backpack.main(list(args))
        self.out = out.getvalue()
        return code, self.out

    def sync(self, **kw):
        os.environ["BACKPACK_HOME"] = self.home
        return backpack.Backpack.load().sync(**kw)

    def path(self, rel):
        return os.path.join(self.root, rel)

    def write(self, rel, text):
        os.makedirs(os.path.dirname(self.path(rel)), exist_ok=True)
        with open(self.path(rel), "wb") as handle:
            handle.write(text if isinstance(text, bytes) else text.encode())

    def read(self, rel):
        with open(self.path(rel), "rb") as handle:
            return handle.read().decode()

    def names(self):
        return sorted(os.path.relpath(os.path.join(d, f), self.root) for d, _, fs in os.walk(self.root) for f in fs)


class Shared:
    """Every test here runs against both kinds of cloud."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = os.path.realpath(self.temp.name)
        self.start()
        self.a, self.b = Machine(self.base, "a", self.connect), Machine(self.base, "b", self.connect)

    def test_new_edit_and_odd_names(self):
        for rel in ("memory/me.md", "skills/a b/SKILL.md", "notes/café & 100% + #1?.md", "empty.txt"):
            self.a.write(rel, "" if rel == "empty.txt" else rel)
        self.a.sync()
        self.b.sync()
        self.assertEqual(self.a.names(), self.b.names())
        self.b.write("memory/me.md", "changed on b")
        self.b.sync()
        self.a.sync()
        self.assertEqual(self.a.read("memory/me.md"), "changed on b")
        again = self.a.sync()
        self.assertFalse(again["up"] or again["down"])

    def test_clash_keeps_both(self):
        self.a.write("plan.md", "start")
        self.a.sync()
        self.b.sync()
        self.a.write("plan.md", "from a")
        self.b.write("plan.md", "from b")
        self.a.sync()
        report = self.b.sync()
        self.assertEqual(report["conflicts"], ["plan.md"])
        self.a.sync()
        self.assertEqual(self.a.names(), self.b.names())
        self.assertEqual({self.a.read(n) for n in self.a.names() if n.startswith("plan")}, {"from a", "from b"})

    def test_same_new_file_twice(self):
        self.a.write("same.md", "x")
        self.b.write("same.md", "x")
        self.a.sync()
        self.assertFalse(self.b.sync()["conflicts"])
        self.a.write("diff.md", "1")
        self.b.write("diff.md", "2")
        self.a.sync()
        self.assertEqual(self.b.sync()["conflicts"], ["diff.md"])

    def test_delete_goes_to_trash_and_edit_beats_delete(self):
        for rel in ("one.md", "two.md"):
            self.a.write(rel, rel)
        self.a.sync()
        self.b.sync()
        os.unlink(self.a.path("one.md"))
        os.unlink(self.a.path("two.md"))
        self.b.write("two.md", "edited")
        self.b.sync()
        self.a.sync()
        self.b.sync()
        self.assertFalse(os.path.exists(self.b.path("one.md")))
        self.assertEqual(self.a.read("two.md"), "edited")
        trashed = [f for _, _, fs in os.walk(os.path.join(self.b.home, "trash")) for f in fs]
        self.assertEqual(trashed, ["one.md"])
        self.assertTrue(any(backpack.TRASH in n and n.endswith("one.md") for n in self.cloud_names()))

    def test_big_delete_waits(self):
        for n in range(25):
            self.a.write(f"f{n}.md", str(n))
        self.a.sync()
        self.b.sync()
        for n in range(25):
            os.unlink(self.a.path(f"f{n}.md"))
        self.assertEqual(len(self.a.sync()["waiting"]), 25)
        self.b.sync()
        self.assertTrue(os.path.exists(self.b.path("f0.md")))
        self.assertEqual(len(self.a.sync(confirm_deletes=True)["removed"]), 25)

    def test_missing_cloud_or_folder_deletes_nothing(self):
        self.a.write("keep.md", "keep")
        self.a.sync()
        self.wipe_cloud()
        with self.assertRaises(backpack.BackpackError):
            self.a.sync()
        self.assertEqual(self.a.read("keep.md"), "keep")

    def test_missing_local_folder_deletes_nothing(self):
        self.a.write("keep.md", "keep")
        self.a.sync()
        os.rename(self.a.root, self.a.root + "-moved")
        with self.assertRaises(backpack.BackpackError):
            self.a.sync()
        self.assertTrue(any(n.endswith("keep.md") for n in self.cloud_names()))

    def test_secrets_and_junk_stay_home(self):
        self.a.write(".env", "A=1")
        self.a.write("notes.md", "key: " + "sk-" + "ant-" + "a" * 30)
        self.a.write("node_modules/x/index.js", "x")
        self.a.write(".git/config", "x")
        os.symlink("/etc/hosts", self.a.path("hosts"))
        held = self.a.sync()["held"]
        self.assertEqual(set(held), {".env", "notes.md", "hosts"})
        self.assertFalse(any("env" in n or "notes" in n or "node_mod" in n or "hosts" in n for n in self.cloud_names()))

    def test_file_that_gains_a_secret_is_not_deleted_elsewhere(self):
        self.a.write("notes.md", "fine")
        self.a.sync()
        self.b.sync()
        self.a.write("notes.md", "sk-" + "ant-" + "a" * 30)
        self.a.sync()
        self.b.sync()
        self.assertEqual(self.b.read("notes.md"), "fine")

    def test_settings_are_private(self):
        self.assertEqual(os.stat(self.a.home).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(os.path.join(self.a.home, "config.json")).st_mode & 0o777, 0o600)

    def test_check_passes_and_leaves_nothing(self):
        before = sorted(self.cloud_names())
        code, out = self.a.run("check")
        self.assertEqual(code, 0, out)
        self.assertEqual(out.count("  ok  "), 7, out)
        self.assertEqual(sorted(self.cloud_names()), before)

    def test_only_one_of_many_writers_wins(self):
        os.environ["BACKPACK_HOME"] = self.a.home
        store = backpack.Backpack.load().store
        first = store.put("race.md", b"0", None)
        with self.assertRaises(backpack.Stale):
            store.put("race.md", b"9", None)
        store.put("race.md", b"1", first)
        with self.assertRaises(backpack.Stale):
            store.put("race.md", b"2", first)
        with self.assertRaises(backpack.Stale):
            store.delete("race.md", first)


class FolderCloud(Shared, unittest.TestCase):
    def start(self):
        self.cloud = os.path.join(self.base, "Dropbox", "Backpack")
        os.makedirs(os.path.dirname(self.cloud))
        self.connect = ["connect", "folder", "--path", self.cloud]

    def cloud_names(self):
        return [os.path.join(d, f) for d, _, fs in os.walk(self.cloud) for f in fs]

    def wipe_cloud(self):
        os.rename(self.cloud, self.cloud + "-gone")

    def test_guided_setup(self):
        with mock.patch("builtins.input", side_effect=["10", self.cloud, self.path_c()]):
            code, out = self.a.run("setup")
        self.assertEqual(code, 0, out)
        self.assertIn("Joined", out)
        self.assertIn("You're set", out)
        with mock.patch("builtins.input", side_effect=EOFError):
            self.assertEqual(self.a.run("setup")[0], 1)
        with mock.patch("builtins.input", side_effect=["99"]):
            self.assertEqual(self.a.run("setup")[0], 1)

    def path_c(self):
        return os.path.join(self.base, "c")

    def test_folders_cannot_nest(self):
        code, out = self.a.run("connect", "folder", "--path", self.a.path("inside"), "--folder", self.a.root)
        self.assertEqual(code, 1, out)


class S3Cloud(Shared, unittest.TestCase):
    conditional = True

    def start(self):
        self.server = fake_s3.serve(page=7, conditional=self.conditional)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        os.environ.update(BACKPACK_KEY="k", BACKPACK_SECRET="s")
        self.connect = ["connect", "s3", "--bucket", "b", "--endpoint", f"http://127.0.0.1:{self.server.server_port}"]

    def cloud_names(self):
        return list(self.server.files)

    def wipe_cloud(self):
        self.server.files.clear()

    def test_unsafe_cloud_names_never_leave_the_folder(self):
        for name in ("backpack/../../evil.md", "backpack//etc/evil.md", "backpack/a\\..\\evil.md", "backpack/x/../../../evil.md"):
            self.server.files[name] = b"evil"
        report = self.a.sync()
        self.assertEqual(len(report["held"]), 4)
        self.assertFalse([f for _, _, fs in os.walk(self.base) for f in fs if "evil" in f])

    def test_link_inside_folder_cannot_redirect_writes(self):
        outside = os.path.join(self.base, "outside")
        os.makedirs(outside)
        os.symlink(outside, self.a.path("trap"))
        self.server.files["backpack/trap/evil.md"] = b"evil"
        with self.assertRaises(backpack.BackpackError):
            self.a.sync()
        self.assertEqual(os.listdir(outside), [])

    def test_twenty_writers_at_once(self):
        if not self.conditional:
            self.skipTest("this cloud can't lock overwrites")
        os.environ["BACKPACK_HOME"] = self.a.home
        store, wins = backpack.Backpack.load().store, []
        tag = store.put("race.md", b"start", None)

        def attempt(n):
            with contextlib.suppress(backpack.Stale):
                store.put("race.md", str(n).encode(), tag)
                wins.append(n)
        threads = [threading.Thread(target=attempt, args=(n,)) for n in range(20)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(len(wins), 1)


class S3WithoutLocks(S3Cloud):
    """A cloud that ignores If-Match. connect has to notice and fall back."""
    conditional = False

    def test_notices(self):
        with open(os.path.join(self.a.home, "config.json")) as handle:
            self.assertFalse(json.load(handle)["store"]["safe_writes"])


class Pieces(unittest.TestCase):
    def test_signature_matches_amazons_published_example(self):
        empty = backpack.sha(b"")
        header = backpack.sign_v4(
            "GET", "examplebucket.s3.amazonaws.com", "/test.txt", {},
            {"Range": "bytes=0-9", "x-amz-content-sha256": empty, "x-amz-date": "20130524T000000Z"}, empty,
            "AKIA" + "IOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCYEXAMPLEKEY", "us-east-1", "20130524T000000Z")
        self.assertTrue(header.endswith("f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"), header)

    def test_mcp_and_link(self):
        with tempfile.TemporaryDirectory() as base:
            base = os.path.realpath(base)
            os.makedirs(os.path.join(base, "cloud"))
            machine = Machine(base, "m", ["connect", "folder", "--path", os.path.join(base, "cloud", "Backpack")])
            machine.write("memory/me.md", "likes short answers")
            machine.write("skills/demo/SKILL.md", "demo")

            def ask(*calls):
                lines = [json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": p}) for i, (m, p) in enumerate(calls)]
                done = subprocess.run([sys.executable, backpack.__file__, "mcp"], input="\n".join(lines) + "\n",
                                      capture_output=True, text=True, env={**os.environ, "BACKPACK_HOME": machine.home})
                return [json.loads(line) for line in done.stdout.splitlines()]

            def use(name, **args):
                result = ask(("tools/call", {"name": name, "arguments": args}))[0]["result"]
                return result["content"][0]["text"], result["isError"]
            self.assertEqual(ask(("initialize", {}))[0]["result"]["serverInfo"]["name"], "backpack")
            text, _ = use("read_file", path="memory/me.md")
            version = text.split("\n")[0].split(": ")[1]
            self.assertFalse(use("write_file", path="memory/me.md", text="v2", version=version)[1])
            self.assertTrue(use("write_file", path="memory/me.md", text="v3", version=version)[1])
            self.assertTrue(use("write_file", path="memory/me.md", text="v3")[1])
            self.assertTrue(use("read_file", path="../home/config.json")[1])
            self.assertIn("memory/me.md:1", use("search", text="V2")[0])
            self.assertFalse(use("handoff", title="Launch page", body="next: footer")[1])
            self.assertIn("next: footer", use("pickup")[0])

            fake_home = os.path.join(base, "user")
            os.makedirs(os.path.join(fake_home, ".claude", "skills", "demo"))
            os.makedirs(os.path.join(fake_home, ".codex"))
            old, os.environ["HOME"] = os.environ["HOME"], fake_home
            try:
                machine.run("link")
            finally:
                os.environ["HOME"] = old
            self.assertTrue(os.path.islink(os.path.join(fake_home, ".codex", "skills", "demo")))
            self.assertFalse(os.path.islink(os.path.join(fake_home, ".claude", "skills", "demo")))


if __name__ == "__main__":
    unittest.main()
