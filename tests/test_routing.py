import unittest

from routing import INNER_UPDATE, edit_shadowrocket, translate
from sync_rules import public_inline_scripts


class RoutingTests(unittest.TestCase):
    def test_shared_rules_preserve_order_and_platform_exceptions(self):
        manifest = {
            "categories": {"test@cn": {
                "clash_code": "shared-test-attr-cn",
                "shadowrocket_file": "shadowrocket/test@cn.list",
                "shadowrocket_script": "shadowrocket/regex/test@cn.js",
            }},
            "geoip": {"private": {"file": "shadowrocket/geoip/private.list", "no_resolve": True}},
        }
        source = [
            INNER_UPDATE,
            "DOMAIN,allowed.example,DIRECT",
            "GEOIP,private,DIRECT,no-resolve",
            "GEOSITE,test@cn,PROXY",
            "PROCESS-NAME,testing.exe,DIRECT",
            r"DOMAIN-REGEX,^region-\d+\.example$,Apple Intelligence",
            "AND,((NETWORK,UDP),(DST-PORT,500-501)),DIRECT",
            "MATCH,DIRECT",
        ]
        clash, iphone, scripts, local, exceptions = translate(source, manifest, "https://example.test")
        self.assertEqual(clash, [*source[:3], "GEOSITE,shared-test-attr-cn,PROXY", *source[4:]])
        rule_lines = [rule for rule, _ in iphone]
        name = next(iter(local))
        self.assertEqual(rule_lines, [
            "DOMAIN,allowed.example,DIRECT",
            "RULE-SET,https://example.test/shadowrocket/geoip/private.list,DIRECT,no-resolve",
            "RULE-SET,https://example.test/shadowrocket/test%40cn.list,Clash_PROXY",
            "SCRIPT,geosite-shared-test-attr-cn,Clash_PROXY",
            f"SCRIPT,{name},Apple_Intelligence",
            "AND,((PROTOCOL,UDP),(DST-PORT,500)),DIRECT",
            "AND,((PROTOCOL,UDP),(DST-PORT,501)),DIRECT",
            "FINAL,DIRECT",
        ])
        self.assertEqual([item["route"] for item in exceptions], [1, 5])
        template = "[General]\nipv6 = false\n[Proxy Group]\nApple_Intelligence = select,US\nUS = select\n[Rule]\nFINAL,PROXY\n"
        result = edit_shadowrocket(template, iphone, scripts, ["US"])
        self.assertIn("Clash_PROXY = select,US,policy-select-name=US", result)
        self.assertIn(f"{name} = type=rule,engine=jsc,script-path={name}.js", result)
        self.assertIn("ipv6 = false", result)

    def test_refuses_unknown_rules_and_early_catch_all(self):
        manifest = {"categories": {}, "geoip": {}}
        for routes in (["URL-REGEX,r,DIRECT", "MATCH,PROXY"], ["MATCH,PROXY", "DOMAIN,a,DIRECT"]):
            with self.subTest(routes=routes), self.assertRaises(ValueError):
                translate(routes, manifest, "https://example.test")

    def test_public_inline_regex_has_remote_script_at_original_position(self):
        expression = r"^region-\d+\.example$"
        assets, paths = public_inline_scripts({"regions": expression})
        manifest = {"categories": {}, "geoip": {}, "inline_regexp": paths}
        rules = [f"DOMAIN-REGEX,{expression},DIRECT", "MATCH,REJECT"]
        clash, iphone, scripts, local, _ = translate(rules, manifest, "https://example.test")
        name, url = next(iter(scripts.items()))
        self.assertEqual(clash, rules)
        self.assertEqual([row for row, _ in iphone], [f"SCRIPT,{name},DIRECT", "FINAL,REJECT"])
        self.assertEqual(url, "https://example.test/shadowrocket/inline/regions.js")
        self.assertIn(b'new RegExp(pattern, "i")', assets[paths[expression]])
        self.assertEqual(local, {})
