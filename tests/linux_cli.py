import os
import pty
import re
import select
import signal
import subprocess
import sys
import tempfile
import termios
import unittest
from pathlib import Path


EXE = Path(sys.argv.pop(1)).resolve()
TEST_KEY = f"{1:064x}"
ETH = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
TRON = "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC"


class LinuxCli(unittest.TestCase):
    def invoke(self, *args, code=0, data="", **kwargs):
        run = subprocess.run([EXE, *args], input=data, capture_output=True, text=True, timeout=30, **kwargs)
        self.assertEqual(run.returncode, code, run.stderr)
        self.assertNotIn(TEST_KEY, run.stdout + run.stderr)
        return run

    def test_version_and_help(self):
        header = Path(__file__).resolve().parents[1] / "src/common/version.h"
        parts = re.findall(r"#define VG_VERSION_(?:MAJOR|MINOR|PATCH) (\d+)", header.read_text())
        self.assertEqual(self.invoke("--version").stdout, "vanity-generator v" + ".".join(parts) + "\n")
        for name in ("eth", "tron", "sol", "ton", "onion", "gpg", "monitor", "verify", "benchmark"):
            with self.subTest(name=name):
                self.assertIn("Usage:", self.invoke("help", name).stdout)

    def test_devices(self):
        text = self.invoke("--devices").stdout
        self.assertIn("OpenCL:", text)
        self.assertIn("CUDA:", text)

    def test_offline_verification(self):
        for coin, expected in (("ethereum", ETH), ("tron", TRON)):
            with self.subTest(coin=coin):
                result = self.invoke("verify", coin, "key", "--expect", expected, data=TEST_KEY + "\n")
                self.assertIn(": MATCH", result.stdout)
        mismatch = self.invoke("verify", "eth", "key", "--expect", "wrong", code=1, data=TEST_KEY)
        self.assertIn("MISMATCH", mismatch.stdout)
        self.invoke("verify", "eth", "key", data="invalid\n", code=1)
        self.invoke("verify", "ton", code=2)

    def test_hidden_input(self):
        for interrupt in (False, True):
            with self.subTest(interrupt=interrupt):
                master, slave = pty.openpty()
                try:
                    saved = termios.tcgetattr(slave)
                    process = subprocess.Popen([EXE, "verify", "eth", "key", "--expect", ETH],
                                               stdin=slave, stdout=slave, stderr=slave)
                    try:
                        self.assertTrue(select.select([master], [], [], 5)[0])
                        self.assertIn(b"Private key", os.read(master, 256))
                        self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                        if interrupt:
                            process.send_signal(signal.SIGINT)
                            self.assertEqual(process.wait(timeout=5), -signal.SIGINT)
                        else:
                            os.write(master, (TEST_KEY + "\n").encode())
                            self.assertEqual(process.wait(timeout=5), 0)
                            self.assertTrue(select.select([master], [], [], 5)[0])
                            self.assertNotIn(TEST_KEY.encode(), os.read(master, 1024))
                        self.assertEqual(termios.tcgetattr(slave), saved)
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait()
                finally:
                    os.close(master)
                    os.close(slave)

    def test_benchmark_child_and_cleanup(self):
        with tempfile.TemporaryDirectory(prefix="vg test ") as tmp:
            folder = Path(tmp)
            build = folder / "build with spaces"
            build.symlink_to(EXE)
            for paths in ([], ["./build with spaces", str(EXE)]):
                result = self.invoke("-b", *paths, "--case", "eth", "--backend", "opencl",
                                     "--device", "2147483647", cwd=tmp, env=dict(os.environ, TMPDIR=tmp), code=1)
                self.assertIn("--device", result.stderr)
                self.assertEqual(list(folder.iterdir()), [build])


if __name__ == "__main__":
    unittest.main()
