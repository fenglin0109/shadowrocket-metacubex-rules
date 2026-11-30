import fnmatch
import json
import re
import subprocess
import unittest

from regex_rules import UnportableRegex, check_script_pattern, convert_regex, mihomo_rule, shadowrocket_script


def match_rocket_rule(rule, hostname):
    kind, value = rule
    if kind == "DOMAIN":
        return hostname == value
    if kind == "DOMAIN-SUFFIX":
        return hostname == value or hostname.endswith("." + value)
    return fnmatch.fnmatchcase(hostname, value)


class RegexConversionTests(unittest.TestCase):
    def check_equivalence(self, expression, hosts):
        status, rules = convert_regex(expression, set())
        self.assertEqual(status, "converted")
        self.assertTrue(rules)
        for hostname in hosts:
            with self.subTest(expression=expression, hostname=hostname):
                expected = bool(re.search(expression, hostname, re.ASCII))
                mh = (mihomo_rule(rule) for rule in rules)
                converted = any(
                    bool(re.search(value, hostname)) if kind == "DOMAIN-REGEX"
                    else match_rocket_rule((kind, value), hostname)
                    for kind, value in mh
                )
                self.assertEqual(any(match_rocket_rule(rule, hostname) for rule in rules), expected)
                self.assertEqual(converted, expected)

    def test_suffix_boundary_and_alternation(self):
        self.check_equivalence(
            r"(^|\.)a[1-3]\.(com|net)$",
            ["a2.net", "x.a3.com", "xx.x.a1.com", "xa1.com", "a4.net", "a2.com.test"],
        )

    def test_optional_and_bounded_repeat(self):
        self.check_equivalence(
            r"^demo[1-3]?[0-2]{0,2}\.example$",
            ["demo.example", "demo3.example", "demo321.example", "demo00.example",
             "x.demo321.example", "demo4.example", "demo323.example", "demo2231.example"],
        )

    def test_wildcard_repetition_needs_at_least_one_character(self):
        self.check_equivalence(
            r"(^|\.)edge-.+\.example$",
            ["edge-a.example", "a.edge-b.example", "edge-site.one.example",
             "edge-.example", "not-edge-a.example", "edge-1.other"],
        )

    def test_unanchored_search(self):
        self.check_equivalence(
            r".+\.dns-[1-2][0-1]\.example$",
            ["a.dns-10.example", "a.b.dns-21.example", "dns-21.example",
             "a.dns-23.example", "a.dns-21.example.invalid"],
        )

    def test_existing_suffix_covers_entire_pattern(self):
        status, rules = convert_regex(r"^demo[0-9]+\.example$", {"example"})
        self.assertEqual((status, rules), ("covered", set()))
        with self.assertRaises(UnportableRegex):
            convert_regex(r"^demo[0-9]+example$", {"example"})

    def test_regex_requiring_features_outside_supported_subset(self):
        for pattern in (r"^a[0-9]+\.example$", r"^a\w{5}\.example$", r"^a|b$",
                        r"^x(?=y)\.example$", r"^x[^.]+\.example$"):
            with self.subTest(pattern=pattern), self.assertRaises(UnportableRegex):
                convert_regex(pattern, set())

    def test_generated_script_preserves_digit_and_domain_boundaries(self):
        examples = [
            (r"^chatgpt-async-webps-prod-\S+-\d+\.webpubsub\.azure\.com$", False,
             ["chatgpt-async-webps-prod-us-west-005.webpubsub.azure.com"],
             ["chatgpt-async-webps-prod-us-west-ab.webpubsub.azure.com",
              "x.chatgpt-async-webps-prod-us-9.webpubsub.azure.com"]),
            (r"(?:^|[.-])(sg|us|alisg|useast|uswest)\d*(?:[.-].*)?\.mchost\.guru$", True,
             ["api-USEAST12-gateway.mchost.guru", "api.sg2.mchost.guru", "us.mchost.guru"],
             ["api-user01.mchost.guru", "api-sgcn.mchost.guru", "api-sg.mchost.guru.example"]),
            (r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", False,
             ["a", "printer-1", "a" * 63], ["a" * 64, "1host", "abc-", "printer.local"]),
            (r"^cdn\d-epicgames-\d+\.file\.myqcloud\.com$", False,
             ["cdn1-epicgames-123.file.myqcloud.com"], ["cdn1-epicgames-123a.file.myqcloud.com"]),
        ]
        execute = """
const vm = require('node:vm');
const jobs = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const answers = jobs.map(({script, host}) => {
  let answer;
  vm.runInNewContext(script, { $request: { hostname: host }, $done: value => { answer = value.matched; } });
  return answer;
});
process.stdout.write(JSON.stringify(answers));
"""
        jobs, expected = [], []
        for expression, ignore_case, yes, no in examples:
            script = shadowrocket_script([expression], ignore_case=ignore_case).decode()
            jobs.extend({"script": script, "host": host} for host in yes + no)
            expected.extend([True] * len(yes) + [False] * len(no))
        result = subprocess.run(["node", "-e", execute], input=json.dumps(jobs), text=True,
                                capture_output=True, check=True, timeout=10)
        self.assertEqual(json.loads(result.stdout), expected)

    def test_reject_unverified_script_grammar(self):
        for pattern in (r"a(?=b)", r"(x+)+$", r"(?i)ab$", r"a\p{L}$", r"a{999999}"):
            with self.subTest(pattern=pattern), self.assertRaises(UnportableRegex):
                check_script_pattern(pattern)


if __name__ == "__main__":
    unittest.main()
