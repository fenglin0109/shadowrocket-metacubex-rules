import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import sync_rules as rules


def build_fixture(categories):
    data = b"".join(
        rules._blob(1, rules._blob(1, tag.upper().encode()) + b"".join(
            rules._blob(2, rules._domain_blob(kind, value)) for kind, value in records
        ))
        for tag, records in categories.items()
    )
    with patch.object(rules, "load_geoip", return_value={}):
        return rules.assemble(data, b"", "a" * 40, list(categories), {}, set(), {})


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

    def test_cn_keywords_stop_publication_before_the_legacy_url_can_be_removed(self):
        artifacts, manifest = build_fixture({
            "cn": [("DOMAIN-SUFFIX", "suffix.cn"), ("DOMAIN-KEYWORD", "special")],
        })
        self.assertEqual(artifacts["shadowrocket/domainset/cn.txt"], b".suffix.cn\n")
        self.assertNotIn(rules.LEGACY_CN_DOMAINSET, artifacts)
        with self.assertRaisesRegex(SystemExit, "complete CN DOMAIN-SET"):
            rules.validate_publication(artifacts, manifest)

    def test_expired_domain_set_is_removed(self):
        with TemporaryDirectory() as work:
            output = Path(work)
            old = "shadowrocket/domainset/obsolete@cn.txt"
            unrelated = "shadowrocket/domainset/kept.js"
            for path in (old, unrelated):
                target = output / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("old", encoding="utf-8")
            (output / "manifest.json").write_text(json.dumps({"files": {old: {}, unrelated: {}}}))
            rules.write_output(output, {"manifest.json": b'{"files": {}}\n'})
            self.assertFalse((output / old).exists())
            self.assertTrue((output / unrelated).is_file())
