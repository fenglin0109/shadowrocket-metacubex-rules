import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import sync_rules as rules


def build_fixture(categories):
    source = {tag: set(records) for tag, records in categories.items()}
    with (
        patch.object(rules, "load_geosite", return_value=source),
        patch.object(rules, "load_geoip", return_value={}),
    ):
        return rules.assemble(b"geosite input", b"geoip input", "a" * 40, list(categories), {}, set(), {})


class DomainSetTests(unittest.TestCase):
    def test_all_categories_export_their_portable_domains(self):
        artifacts, manifest = build_fixture({
            "cn": [("DOMAIN", "exact.cn"), ("DOMAIN-SUFFIX", "suffix.cn")],
            "mixed": [
                ("DOMAIN-SUFFIX", "sub.example"),
                ("DOMAIN-SUFFIX", "SUB.example"),
                ("DOMAIN-KEYWORD", "keyword"),
                ("DOMAIN-REGEX", r"^server[12]\.example$"),
                ("DOMAIN-REGEX", r"^wild-.+\.example$"),
            ],
        })
        rules.validate_publication(artifacts, manifest)
        self.assertEqual(artifacts[rules.LEGACY_CN_DOMAINSET], b"exact.cn\n.suffix.cn\n")
        self.assertEqual(artifacts["shadowrocket/domainset/cn.txt"], b".suffix.cn\nexact.cn\n")
        path = "shadowrocket/domainset/mixed.txt"
        expected = b".sub.example\nserver1.example\nserver2.example\n"
        self.assertEqual(artifacts[path], expected)
        self.assertIn(b"DOMAIN-KEYWORD,keyword\n", artifacts["shadowrocket/mixed.list"])
        self.assertIn(b"DOMAIN-WILDCARD,wild-?*.example\n", artifacts["shadowrocket/mixed.list"])
        category = manifest["categories"]["mixed"]
        self.assertEqual(category["shadowrocket_domainset"], path)
        self.assertEqual(category["shadowrocket_domainset_count"], 3)
        self.assertIn(path, category["files"])
        self.assertEqual(manifest["files"][path], {"bytes": len(expected), "sha256": rules.sha256(expected)})
        self.assertTrue(all(name.startswith("shadowrocket/") for name in manifest["files"]))
        self.assertEqual(set(artifacts), {*manifest["files"], "manifest.json"})
        self.assertEqual(manifest["source"]["geoip_sha256"], rules.sha256(b"geoip input"))

    def test_cn_keywords_stop_publication_before_the_legacy_url_can_be_removed(self):
        artifacts, manifest = build_fixture({
            "cn": [("DOMAIN-SUFFIX", "suffix.cn"), ("DOMAIN-KEYWORD", "special")],
        })
        self.assertEqual(artifacts["shadowrocket/domainset/cn.txt"], b".suffix.cn\n")
        self.assertNotIn(rules.LEGACY_CN_DOMAINSET, artifacts)
        with self.assertRaisesRegex(SystemExit, "complete CN DOMAIN-SET"):
            rules.validate_publication(artifacts, manifest)

    def test_expired_generated_files_are_removed(self):
        with TemporaryDirectory() as work:
            output = Path(work)
            stale = (
                "shadowrocket/domainset/obsolete@cn.txt",
                "mihomo-full/test.list",
                "mihomo-portable/test.list",
                "geosite.dat",
                "geoip.dat",
                "shared-geosite.dat",
            )
            unrelated = ("shadowrocket/domainset/kept.js", "manual.dat")
            old_paths = (*stale, *unrelated)
            for path in old_paths:
                target = output / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("old", encoding="utf-8")
            (output / "manifest.json").write_text(json.dumps({"files": dict.fromkeys(old_paths, {})}))
            rules.write_output(output, {"manifest.json": b'{"files": {}}\n'})
            for path in stale:
                self.assertFalse((output / path).exists())
            for path in unrelated:
                self.assertTrue((output / path).is_file())
