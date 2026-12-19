"""Regression tests for the offline Markdown checker. Only private, temporary fixtures."""

import base64
import runpy
import tempfile
import unittest
from pathlib import Path

scan = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/check-docs.py"))["scan"]


class DocsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.docs = self.root / "docs"
        self.docs.mkdir()

    def check(self, readme, expected, links):
        (self.root / "README.md").write_text(readme, encoding="utf-8")
        _, seen, errors = scan(self.root)
        self.assertEqual(expected, [error.split(": ")[-1] for error in errors])
        self.assertEqual(seen, links)

    def test_heading_syntax_and_duplicates(self):
        self.check("""# 0.1.4 更新后复测
## *LXC* 和 [OVS](https://example.org) ###
## 启动
### 启动-1
## 启动
### 配置 `USER_ID` 与 _API_
[更新](#014-更新后复测) [链接](#lxc-和-ovs)
[A](#启动-1) [B](#启动-2) [C](#配置-user_id-与-api)
[漂移](#启动-3)""", ["unknown heading"], 6)

    def test_encoded_relative_and_rooted_links(self):
        (self.docs / "手 册.md").write_text("# 升级", encoding="utf-8")
        self.check("""[甲](docs/手%20册.md#%E5%8D%87%E7%BA%A7)
[乙](</docs/手 册.md#升级> "标题")
[丙](docs/手%20册.md#安装)""", ["unknown heading"], 3)

    def test_fences_and_inline_code(self):
        self.check("""````sh
[假链接](missing)
```
# 不是标题
````
~~~text
[也不是链接](missing)
~~~
`[样例](not-a-file)` [外部](https://example.org/)
[悬空](#不是标题)""", ["unknown heading"], 1)
        self.check("~~~\n", ["unclosed code fence"], 0)

    def test_symlinks_and_traversal(self):
        (self.docs / "alias").symlink_to(self.root, target_is_directory=True)
        self.check("[甲](docs/alias/README.md) [乙](%2E%2E/README.md) [丙](absent.md)",
                   ["missing, linked or out-of-tree target"] * 3, 3)

    def test_screenshot_links(self):
        (self.docs / "partial.webp").write_bytes(b"RIFF" + (32).to_bytes(4, "little") + b"WEBP")
        self.check("![甲](docs/) [乙](docs/partial.webp) ![丙](docs/missing.webp)",
                   ["invalid image target", "invalid or truncated WebP",
                    "missing, linked or out-of-tree target"], 3)

    def test_png_container(self):
        # 1x1 PNG with a single image data chunk, independent of repository screenshots.
        data = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR4"
                                "2mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
        path = self.docs / "screen.PNG"
        path.write_bytes(data)
        self.check("![预检](docs/screen.PNG)", [], 1)
        cases = {
            "pointer": b"version https://git-lfs.github.com/spec/v1\n",
            "truncated": data[:-1],
            "trailing": data + b"x",
            "corrupt IDAT": data[:42] + bytes([data[42] ^ 1]) + data[43:],
            "missing IDAT": data[:33] + data[-12:],
            "duplicate header": data[:33] + data[8:],
            "oversized chunk": data[:33] + b"\xff\xff\xff\xffIDAT",
        }
        for name, bad in cases.items():
            with self.subTest(name=name):
                path.write_bytes(bad)
                self.check("[窄屏](docs/screen.PNG)", ["invalid or truncated PNG"], 1)


if __name__ == "__main__":
    unittest.main()
