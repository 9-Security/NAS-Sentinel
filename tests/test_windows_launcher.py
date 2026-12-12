"""
Windows launcher tests (issue #15). Run only on Windows (CI: windows-latest).

* VBS interpreter discovery via `cscript ... /resolve-only` in a controlled
  environment: PATH, hint file, per-user and all-users installs, Windows Store
  stub rejection, precedence.
* start-nas-sentinel.bat end to end (unattended): starts the real server,
  only reports [OK] once the port is listening, writes the hint file, and
  stop-nas-sentinel.bat stops it. Failure path: no [OK], non-zero exit.

Everything runs in a temporary copy of the launcher files; the real
checkout and any installed "NAS-Sentinel" scheduled task are never touched.
"""
import http.client
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
IS_WINDOWS = os.name == "nt"
PY_DIR = Path(sys.executable).resolve().parent
PYTHONW = PY_DIR / "pythonw.exe"


def _scheduled_task_installed() -> bool:
    r = subprocess.run(["schtasks", "/query", "/tn", "NAS-Sentinel"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return r.returncode == 0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


@unittest.skipUnless(IS_WINDOWS, "Windows launcher scripts")
class LauncherTestBase(unittest.TestCase):
    def setUp(self):
        if not PYTHONW.is_file():
            self.skipTest(f"pythonw.exe not found next to {sys.executable}")
        self.tmp = Path(tempfile.mkdtemp(prefix="ns-launcher-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "NAS-Sentinel"
        self.root.mkdir()
        for name in ("start-nas-sentinel.bat", "stop-nas-sentinel.bat"):
            text = (REPO / name).read_text(encoding="utf-8").replace("\r\n", "\n")
            (self.root / name).write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
        shutil.copy2(REPO / "start-nas-sentinel-background.vbs", self.root)
        shutil.copytree(REPO / "scripts", self.root / "scripts")
        shutil.copytree(REPO / "nas-sentinel", self.root / "nas-sentinel",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        data = self.root / "nas-sentinel" / "data"
        for f in data.iterdir():
            if ".example." not in f.name:
                f.unlink() if f.is_file() else shutil.rmtree(f)
        # Empty stand-ins for install locations so the runner's own Pythons don't leak in.
        self.fake_local = self.tmp / "LocalAppData"
        self.fake_pf = self.tmp / "ProgramFiles"
        self.fake_pf86 = self.tmp / "ProgramFilesX86"
        self.fake_drive = self.tmp / "SystemDrive"
        for d in (self.fake_local, self.fake_pf, self.fake_pf86, self.fake_drive):
            d.mkdir()

    def env(self, with_python_on_path=True, extra_path=(), **overrides):
        env = {k.upper(): v for k, v in os.environ.items()}
        sysroot = env.get("SYSTEMROOT", r"C:\Windows")
        path = list(map(str, extra_path))
        if with_python_on_path:
            path.append(str(PY_DIR))
        path += [rf"{sysroot}\System32", sysroot, rf"{sysroot}\System32\Wbem",
                 rf"{sysroot}\System32\WindowsPowerShell\v1.0"]
        env.update({
            "PATH": ";".join(path),
            "LOCALAPPDATA": str(self.fake_local),
            "USERPROFILE": str(self.tmp / "Profile"),
            "PROGRAMFILES": str(self.fake_pf),
            "PROGRAMFILES(X86)": str(self.fake_pf86),
            "SYSTEMDRIVE": str(self.fake_drive),
        })
        env.pop("NAS_SENTINEL_PYTHONW", None)
        env.pop("MONITOR_PORT", None)
        env.update({k.upper(): v for k, v in overrides.items()})
        return env

    def resolve(self, env):
        result_file = self.tmp / f"resolve.{time.monotonic_ns()}.txt"
        r = subprocess.run(
            ["cscript", "//nologo", str(self.root / "start-nas-sentinel-background.vbs"),
             "/resolve-only", str(result_file)],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", timeout=60,
        )
        # Read the UTF-16LE result file: console output cannot carry every Unicode path.
        self.assertTrue(result_file.is_file(), f"no result; rc={r.returncode} out={r.stdout} err={r.stderr}")
        source, _, path = result_file.read_text(encoding="utf-16").strip().partition("|")
        return r.returncode, source, path

    def write_hint(self, content: str, encoding: str = "utf-16-le"):
        hint = self.root / "nas-sentinel" / "data" / "launcher_python.txt"
        hint.write_bytes(content.encode(encoding))  # bytes: no newline translation
        return hint

    @staticmethod
    def fake_exe(path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"MZ")  # existence is all /resolve-only checks
        return path


class VbsResolutionTests(LauncherTestBase):
    def test_python_only_on_path_is_found(self):
        # Exact #15 scenario: no portable runtime, no per-user install, Python on PATH only.
        rc, source, path = self.resolve(self.env())
        self.assertEqual((rc, source), (0, "path"))
        self.assertEqual(Path(path).resolve(), PYTHONW.resolve())

    def test_windowsapps_stub_on_path_is_skipped(self):
        stub_dir = self.tmp / "Microsoft" / "WindowsApps"
        self.fake_exe(stub_dir / "pythonw.exe")
        rc, source, path = self.resolve(self.env(extra_path=[stub_dir]))
        self.assertEqual((rc, source), (0, "path"))
        self.assertNotIn("windowsapps", path.lower())

    def test_hint_file_used_when_python_not_on_path(self):
        # Scheduled-task scenario: task environment lacks the PATH entry the .bat saw.
        self.write_hint(str(PYTHONW))  # exactly what start-nas-sentinel.bat writes
        rc, source, path = self.resolve(self.env(with_python_on_path=False))
        self.assertEqual((rc, source), (0, "hint"))
        self.assertEqual(Path(path).resolve(), PYTHONW.resolve())

    def test_hand_edited_hint_with_bom_quotes_and_extra_cr(self):
        # Notepad "UTF-8 with BOM", quoted path, stray CR: still resolves via hint.
        hint = self.write_hint("")
        hint.write_bytes(b"\xef\xbb\xbf" + f'"{PYTHONW}"\r\r\n'.encode("utf-8"))
        rc, source, path = self.resolve(self.env(with_python_on_path=False))
        self.assertEqual((rc, source), (0, "hint"))
        self.assertEqual(Path(path).resolve(), PYTHONW.resolve())

    def test_hint_with_non_ascii_path(self):
        # e.g. a Windows account named in Chinese: C:\Users\王小明\...
        target = self.fake_exe(self.tmp / "使用者 王小明" / "Python312" / "pythonw.exe")
        self.write_hint(str(target))
        rc, source, path = self.resolve(self.env(with_python_on_path=False))
        self.assertEqual((rc, source), (0, "hint"))
        self.assertEqual(path, str(target))

    def test_hint_tolerates_bom_crlf_and_ansi(self):
        variants = {
            "utf-16-le + BOM + CRLF": ("\ufeff" + f"{PYTHONW}\r\n", "utf-16-le"),
            "ANSI + CR CR LF": (f"  {PYTHONW}\r\r\n", "mbcs"),
        }
        for label, (content, enc) in variants.items():
            with self.subTest(label):
                self.write_hint(content, enc)
                rc, source, path = self.resolve(self.env(with_python_on_path=False))
                self.assertEqual((rc, source), (0, "hint"))
                self.assertEqual(Path(path).resolve(), PYTHONW.resolve())

    def test_stale_hint_falls_through(self):
        self.write_hint(str(self.tmp / "gone" / "pythonw.exe"))
        rc, source, _ = self.resolve(self.env())
        self.assertEqual((rc, source), (0, "path"))

    def test_per_user_install_newest_version_first(self):
        base = self.fake_local / "Programs" / "Python"
        self.fake_exe(base / "Python312" / "pythonw.exe")
        newest = self.fake_exe(base / "Python314" / "pythonw.exe")  # 3.14+ (#15)
        rc, source, path = self.resolve(self.env(with_python_on_path=False))
        self.assertEqual((rc, source), (0, "user-install"))
        self.assertEqual(Path(path), newest)

    def test_all_users_install_found(self):
        target = self.fake_exe(self.fake_pf86 / "Python313-32" / "pythonw.exe")
        rc, source, path = self.resolve(self.env(with_python_on_path=False))
        self.assertEqual((rc, source), (0, "all-users-install"))
        self.assertEqual(Path(path), target)

    def test_env_override_takes_precedence(self):
        other = self.fake_exe(self.tmp / "custom" / "pythonw.exe")
        rc, source, path = self.resolve(self.env(NAS_SENTINEL_PYTHONW=str(other)))
        self.assertEqual((rc, source), (0, "env"))
        self.assertEqual(Path(path), other)


class BatEndToEndTests(LauncherTestBase):
    def setUp(self):
        super().setUp()
        if _scheduled_task_installed():
            self.skipTest("a real NAS-Sentinel scheduled task is installed; refusing to trigger it")
        self.port = _free_port()
        self.addCleanup(self._stop)

    def _run_bat(self, name, env, timeout=90):
        # Output goes to a file, not a pipe: the detached server (via start/wscript)
        # may inherit the handle, and a pipe would then never reach EOF.
        out_path = self.tmp / f"{name}.{time.monotonic_ns()}.log"
        with open(out_path, "wb") as out:
            proc = subprocess.run(["cmd", "/c", str(self.root / name)], cwd=self.root, env=env,
                                  stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                  timeout=timeout)
        proc.stdout = out_path.read_bytes().decode("utf-8", errors="replace")
        return proc

    def _stop(self):
        env = self.env(NAS_SENTINEL_UNATTENDED="1", MONITOR_PORT=str(self.port))
        try:
            self._run_bat("stop-nas-sentinel.bat", env, timeout=60)
        except Exception:
            pass

    def test_start_reports_ok_only_when_listening_then_stop(self):
        env = self.env(NAS_SENTINEL_UNATTENDED="1", MONITOR_PORT=str(self.port), API_TOKEN="launcher-test-token")
        r = self._run_bat("start-nas-sentinel.bat", env)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("[OK] Local server is listening", r.stdout)
        self.assertTrue(_port_open(self.port))

        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", "/")
        self.assertEqual(conn.getresponse().status, 200)
        conn.close()

        data = self.root / "nas-sentinel" / "data"
        hint = (data / "launcher_python.txt").read_text(encoding="utf-16-le").strip()
        self.assertTrue(Path(hint).is_file(), hint)
        self.assertIn("launch python=", (data / "launcher.log").read_text(encoding="mbcs", errors="replace"))
        # The hint the .bat wrote must be usable by the VBS when the scheduled
        # task's environment has no Python on PATH (#15).
        rc, source, path = self.resolve(self.env(with_python_on_path=False))
        self.assertEqual((rc, source), (0, "hint"))
        self.assertEqual(Path(path).resolve(), Path(hint).resolve())

        # Second start must not spawn a duplicate server.
        r2 = self._run_bat("start-nas-sentinel.bat", env)
        self.assertEqual(r2.returncode, 0, r2.stdout)
        self.assertIn("already running", r2.stdout)

        s = self._run_bat("stop-nas-sentinel.bat", env, timeout=60)
        self.assertEqual(s.returncode, 0, s.stdout)
        deadline = time.monotonic() + 15
        while _port_open(self.port) and time.monotonic() < deadline:
            time.sleep(0.5)
        self.assertFalse(_port_open(self.port), "server still listening after stop-nas-sentinel.bat")

    def test_start_failure_is_reported_not_ok(self):
        # An out-of-range port makes the server crash at bind(), so nothing ever
        # listens: the .bat must report failure instead of printing [OK].
        bad_port = "99999"
        env = self.env(NAS_SENTINEL_UNATTENDED="1", MONITOR_PORT=bad_port)
        r = self._run_bat("start-nas-sentinel.bat", env)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("[OK] Local server is listening", r.stdout)
        self.assertIn("did not start listening", r.stdout)


if __name__ == "__main__":
    unittest.main()
