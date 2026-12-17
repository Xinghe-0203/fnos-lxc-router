"""Local packaging verifier regression tests with disposable, inert fixtures."""

import io
import runpy
import tarfile
import tempfile
import unittest
from pathlib import Path

verify = runpy.run_path(str(Path(__file__).resolve().parents[1] / "packaging/fpk/verify.py"))


class StageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.stage = Path(temp.name)
        self.payload = verify["payload"]
        for name in verify["OUTER"] | {"app/" + n for n in verify["INNER"]}:
            item = self.stage / name
            item.parent.mkdir(parents=True, exist_ok=True)
            item.write_bytes(b"test fixture")
            item.chmod(0o755 if name in verify["SCRIPTS"] or
                       name == "app/" + verify["BINARY"] else 0o644)

        # Fixture permissions must not depend on the caller's umask.
        for item in self.stage.rglob("*"):
            if item.is_dir():
                item.chmod(0o755)

    def test_expected_stage(self):
        outer, inner = self.payload(self.stage)
        self.assertEqual(set(outer), verify["OUTER"])
        self.assertEqual(set(inner), verify["INNER"])

    def test_ui_config_must_match_packaged_source(self):
        source = (verify["ROOT"] / "src/app/ui/config").read_bytes()
        old_title = source.replace("飞牛旁路由管理器".encode(), "旁路由管理器".encode())
        self.assertNotEqual(old_title, source)
        verify["verify_ui_config"](source)
        with self.assertRaisesRegex(SystemExit, "ui/config differs from source"):
            verify["verify_ui_config"](old_title)

    def test_unexpected_empty_directory(self):
        (self.stage / "leftovers").mkdir()
        with self.assertRaisesRegex(SystemExit, "unexpected stage directory: leftovers"):
            self.payload(self.stage)

    def test_non_regular_entry_rejected_without_reading_it(self):
        name = self.stage / "manifest"
        name.unlink()
        name.symlink_to("ICON.PNG")
        with self.assertRaisesRegex(SystemExit, "unexpected stage file: manifest"):
            self.payload(self.stage)

    def test_operator_kit_file_size_before_read(self):
        kit = self.stage / "app" / verify["KIT"]
        with kit.open("wb") as fd:
            fd.truncate(verify["KIT_LIMIT"] + 1)
        with self.assertRaisesRegex(SystemExit, "invalid stage size"):
            self.payload(self.stage)

    def test_stage_executable_requires_safe_permissions(self):
        exe = self.stage / "app" / verify["BINARY"]
        for mode, reason in ((0o644, "unsafe executable"), (0o775, "unsafe executable"),
                             (0o4755, "special permission bits")):
            with self.subTest(mode=oct(mode)):
                exe.chmod(mode)
                with self.assertRaisesRegex(SystemExit, reason):
                    self.payload(self.stage)

    def test_stage_modes_match_signer_input(self):
        for name, mode, reason in (
            (".", 0o755, "private stage directory"),
            ("app/ui", 0o700, "unexpected directory mode"),
            ("cmd", 0o777, "unexpected directory mode"),
            ("app/ui/images/icon_64.png", 0o600, "unexpected file mode"),
            ("config/privilege", 0o666, "unexpected file mode"),
            ("wizard/install", 0o755, "unexpected file mode"),
            ("app/" + verify["KIT"], 0o755, "unexpected file mode"),
            ("app/" + verify["BINARY"], 0o700, "unsafe executable"),
        ):
            with self.subTest(name=name, mode=oct(mode)):
                item = self.stage / name
                before = item.stat().st_mode & 0o7777
                try:
                    item.chmod(mode)
                    with self.assertRaisesRegex(SystemExit, reason):
                        self.payload(self.stage)
                finally:
                    item.chmod(before)

    def test_debug_archive_modes_match_helper_pair(self):
        for name, mode, reason in (
            ("app.tgz", 0o600, "unexpected file mode"),
            ("app.tgz", 0o666, "unexpected file mode"),
            ("ui/images/icon_256.png", 0o600, "unexpected file mode"),
            (verify["KIT"], 0o755, "unexpected file mode"),
            ("ui/", 0o700, "unexpected directory mode"),
            ("ui/", 0o777, "unexpected directory mode"),
            (verify["BINARY"], 0o700, "unsafe executable"),
        ):
            with self.subTest(name=name, mode=oct(mode)):
                blob = io.BytesIO()
                with tarfile.open(fileobj=blob, mode="w") as archive:
                    info = tarfile.TarInfo(name)
                    if name.endswith("/"):
                        info.type = tarfile.DIRTYPE
                    info.mode = mode
                    archive.addfile(info)
                blob.seek(0)
                with tarfile.open(fileobj=blob) as archive:
                    expected = {"ui/config"} if name.endswith("/") else {name}
                    with self.assertRaisesRegex(SystemExit, reason):
                        verify["unpack"](archive, expected)

    def test_archive_executable_requires_safe_permissions(self):
        blob = io.BytesIO()
        with tarfile.open(fileobj=blob, mode="w") as archive:
            info = tarfile.TarInfo("cmd/main")
            info.mode = 0o775
            archive.addfile(info)
        blob.seek(0)
        with tarfile.open(fileobj=blob) as archive:
            with self.assertRaisesRegex(SystemExit, "unsafe executable: cmd/main"):
                verify["unpack"](archive, {"cmd/main"})


if __name__ == "__main__":
    unittest.main()
