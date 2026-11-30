"""Build matched Shadowrocket and Mihomo lists from one pinned MetaCubeX snapshot."""

import argparse
import hashlib
import ipaddress
import json
import re
import subprocess
import time
from collections import Counter
from pathlib import Path
from urllib.request import Request, urlopen

from regex_rules import UnportableRegex, check_script_pattern, convert_regex, shadowrocket_script

ROOT = Path(__file__).resolve().parent
UPSTREAM = "MetaCubeX/meta-rules-dat"
UPSTREAM_BRANCH = "release"
DOMAIN_TYPES = ("DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-SUFFIX", "DOMAIN")
DOMAINSET_TYPES = {"DOMAIN", "DOMAIN-SUFFIX"}
LEGACY_CN_DOMAINSET = "shadowrocket/cn-domainset.txt"
IP_SELECTORS = {"private": True, "telegram": True, "cn": False}
SELECTOR = re.compile(r"[a-z0-9_!-]+(?:@[a-z0-9_-]+)*")
REVISION = re.compile(r"[a-f0-9]{40}")
MAX_DOWNLOAD = 64 * 1024 * 1024


def _varint(data, cursor):
    value = 0
    for shift in range(0, 70, 7):
        byte = data[cursor]
        cursor += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, cursor
    raise ValueError("invalid protobuf varint")


def _fields(data):
    cursor = 0
    while cursor < len(data):
        key, cursor = _varint(data, cursor)
        wire_type = key & 7
        if wire_type == 0:
            value, cursor = _varint(data, cursor)
        elif wire_type == 2:
            size, cursor = _varint(data, cursor)
            end = cursor + size
            if end > len(data):
                raise ValueError("truncated protobuf field")
            value = data[cursor:end]
            cursor = end
        else:
            raise ValueError(f"unexpected protobuf wire type {wire_type}")
        yield key >> 3, value


def _domain(data):
    kind_id = 0
    value = None
    attributes = set()
    for field, content in _fields(data):
        if field == 1:
            kind_id = content
        elif field == 2:
            value = content.decode()
        elif field == 3:
            attribute = next(text for number, text in _fields(content) if number == 1)
            attributes.add(attribute.decode().lower())
    if kind_id >= len(DOMAIN_TYPES) or not value:
        raise ValueError("invalid GeoSite domain entry")
    return DOMAIN_TYPES[kind_id], value, attributes


def load_geosite(data, selectors):
    base_labels = {selector.split("@")[0] for selector in selectors}
    source = {}
    for field, group in _fields(data):
        if field != 1:
            continue
        fields = list(_fields(group))
        label = next(value for number, value in fields if number == 1).decode().lower()
        if label in base_labels:
            source[label] = [_domain(value) for number, value in fields if number == 2]
    output = {}
    for selector in selectors:
        label, *attributes = selector.split("@")
        required = set(attributes)
        output[selector] = {
            (kind, value) for kind, value, present in source.get(label, ())
            if required <= present
        }
        if not output[selector]:
            raise ValueError(f"missing or empty official category: {selector}")
    return output


def _encode_varint(value):
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def _blob(field, value):
    return _encode_varint((field << 3) | 2) + _encode_varint(len(value)) + value


def _domain_blob(kind, value):
    return b"\x08" + _encode_varint(DOMAIN_TYPES.index(kind)) + _blob(2, value.encode())


def _shared_tag(tag):
    return "shared-" + tag.replace("@", "-attr-")


def shared_geosite(data, categories):
    # Keep all upstream codes for DNS/fake-IP options. The new codes are the
    # exact, independently editable routing selections used on both clients.
    upstream_labels = set(load_geosite_labels(data))
    extra_groups = []
    for tag, records in categories.items():
        label = _shared_tag(tag).upper()
        if label in upstream_labels:
            raise ValueError(f"duplicate GeoSite code: {label}")
        upstream_labels.add(label)
        parts = [_blob(1, label.encode())]
        parts.extend(_blob(2, _domain_blob(kind, value)) for kind, value in sorted(records))
        extra_groups.append(_blob(1, b"".join(parts)))
    return data + b"".join(extra_groups)


def load_geosite_labels(data):
    for number, group in _fields(data):
        if number == 1:
            yield next(value for field, value in _fields(group) if field == 1).decode().upper()


def load_geoip(data):
    networks = {}
    for number, group in _fields(data):
        if number != 1:
            continue
        fields = list(_fields(group))
        tag = next(value for field, value in fields if field == 1).decode().lower()
        if tag not in IP_SELECTORS:
            continue
        if tag in networks or any(field == 3 and value for field, value in fields):
            raise ValueError(f"duplicate or inverted GeoIP category: {tag}")
        records = set()
        for field, value in fields:
            if field != 2:
                continue
            cidr = dict(_fields(value))
            address = ipaddress.ip_address(cidr[1])
            network = ipaddress.ip_network((address, cidr.get(2, 0)))
            kind = "IP-CIDR6" if network.version == 6 else "IP-CIDR"
            records.add((kind, network.with_prefixlen))
        networks[tag] = records
    if networks.keys() != IP_SELECTORS.keys() or any(not value for value in networks.values()):
        raise ValueError("missing or empty official GeoIP category")
    return networks


def upstream_revision():
    text = subprocess.check_output(
        ["git", "ls-remote", "--exit-code", "--refs", f"https://github.com/{UPSTREAM}.git",
         f"refs/heads/{UPSTREAM_BRANCH}"],
        text=True, timeout=30,
    )
    return text.split()[0]


def fetch_snapshot(revision, filename):
    url = f"https://raw.githubusercontent.com/{UPSTREAM}/{revision}/{filename}"
    for attempt in range(3):
        try:
            with urlopen(Request(url, headers={"User-Agent": "metacubex-rule-sync"}), timeout=45) as response:
                data = response.read(MAX_DOWNLOAD + 1)
            if not data.startswith(b"\x0a") or len(data) > MAX_DOWNLOAD:
                raise ValueError("response is not a supported GeoSite snapshot")
            return data
        except OSError:
            if attempt == 2:
                raise
            time.sleep(attempt + 1)


def read_names(filename):
    return [
        line.strip() for line in (ROOT / filename).read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def read_inputs():
    selectors = read_names("categories.txt")
    if not selectors or len(selectors) != len(set(selectors)) or not all(
        SELECTOR.fullmatch(item) for item in selectors
    ):
        raise ValueError("categories.txt needs unique GeoSite selectors")
    overrides = json.loads((ROOT / "overrides.json").read_text(encoding="utf-8"))
    if not isinstance(overrides, dict) or not overrides.keys() <= set(selectors):
        raise ValueError("overrides.json may only refer to selected categories")
    script_categories = set(read_names("script-categories.txt"))
    if not script_categories <= set(selectors):
        raise ValueError("script-categories.txt may only refer to selected categories")
    return selectors, overrides, script_categories


def override_rules(records, changes):
    if not isinstance(changes, dict) or changes.keys() - {"add", "remove"}:
        raise ValueError("each category accepts only add and remove")
    clean = {}
    for action in ("add", "remove"):
        rules = set()
        for entry in changes.get(action, []):
            if not isinstance(entry, list) or len(entry) != 2 or not all(isinstance(x, str) for x in entry):
                raise ValueError("an override must have [type, value]")
            kind, value = entry
            if kind not in DOMAIN_TYPES or not value or "\n" in value or "\r" in value:
                raise ValueError(f"unsupported override: {entry!r}")
            rules.add((kind, value))
        clean[action] = rules
    return (records - clean["remove"]) | clean["add"]


def portable_rules(source):
    plain = {(kind, value.lower()) for kind, value in source if kind != "DOMAIN-REGEX"}
    for kind, value in plain:
        if not re.fullmatch(r"[a-z0-9_.-]+", value):
            raise ValueError(f"invalid plain domain condition: {(kind, value)!r}")
    suffixes = {value for kind, value in plain if kind == "DOMAIN-SUFFIX"}
    decisions = []
    scripts = []
    for _, value in sorted(rule for rule in source if rule[0] == "DOMAIN-REGEX"):
        try:
            status, rules = convert_regex(value, suffixes)
        except UnportableRegex as error:
            try:
                check_script_pattern(value)
            except UnportableRegex as script_error:
                decisions.append({"pattern": value, "status": "unresolved", "reason": str(script_error)})
            else:
                scripts.append(value)
                decisions.append({"pattern": value, "status": "scripted", "reason": str(error)})
        else:
            plain.update(rules)
            decisions.append({"pattern": value, "status": status, "emitted": len(rules)})
    return plain, scripts, decisions


def rule_text(items):
    return "".join(f"{kind},{value}\n" for kind, value in sorted(set(items))).encode()


def domainset_entries(items):
    return {
        ("." if kind == "DOMAIN-SUFFIX" else "") + value
        for kind, value in items if kind in DOMAINSET_TYPES
    }


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def public_inline_scripts(expressions):
    if not isinstance(expressions, dict):
        raise ValueError("inline-regex.json must map public script names to host expressions")
    files, locations = {}, {}
    for name, expression in sorted(expressions.items()):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name) or not isinstance(expression, str):
            raise ValueError("inline regex needs a lowercase script filename and one expression")
        if expression in locations:
            raise ValueError("duplicate public inline regex expression")
        path = f"shadowrocket/inline/{name}.js"
        files[path] = shadowrocket_script([expression], ignore_case=True)
        locations[expression] = path
    return files, locations


def assemble(data, geoip, revision, selectors, overrides, script_categories, inline_regexp):
    categories = {
        tag: override_rules(records, overrides.get(tag, {}))
        for tag, records in load_geosite(data, selectors).items()
    }
    artifacts = {"geosite.dat": data, "shared-geosite.dat": shared_geosite(data, categories), "geoip.dat": geoip}
    inline_files, inline_locations = public_inline_scripts(inline_regexp)
    artifacts.update(inline_files)
    manifest = {
        "source": {
            "repository": f"https://github.com/{UPSTREAM}",
            "branch": UPSTREAM_BRANCH,
            "revision": revision,
            "sha256": sha256(data),
        },
        "categories": {},
        "geoip": {},
        "inline_regexp": inline_locations,
        "new_script_categories": [],
    }
    for tag, networks in load_geoip(geoip).items():
        name = f"shadowrocket/geoip/{tag}.list"
        option = ",no-resolve" if IP_SELECTORS[tag] else ""
        artifacts[name] = "".join(f"{kind},{cidr}{option}\n" for kind, cidr in sorted(networks)).encode()
        manifest["geoip"][tag] = {"file": name, "no_resolve": IP_SELECTORS[tag], "count": len(networks)}
    totals = Counter()
    for tag, source in categories.items():
        portable, scripted, decisions = portable_rules(source)
        classic = f"mihomo-full/{tag}.list"
        rocket = f"shadowrocket/{tag}.list"
        domainset = f"shadowrocket/domainset/{tag}.txt"
        entries = sorted(domainset_entries(portable))
        artifacts[classic] = rule_text(source)
        artifacts[rocket] = rule_text(portable)
        artifacts[domainset] = "".join(f"{entry}\n" for entry in entries).encode("utf-8")
        files = [classic, rocket, domainset]
        script = None
        if scripted and tag not in script_categories:
            manifest["new_script_categories"].append(tag)
        if scripted or tag in script_categories:
            script = f"shadowrocket/regex/{tag}.js"
            artifacts[script] = shadowrocket_script(scripted)
            files.append(script)
        if tag == "cn" and not scripted and all(kind in DOMAINSET_TYPES for kind, _ in portable):
            artifacts[LEGACY_CN_DOMAINSET] = "".join(
                ("." if kind == "DOMAIN-SUFFIX" else "") + value + "\n"
                for kind, value in sorted(portable)
            ).encode()
            files.append(LEGACY_CN_DOMAINSET)
        count = Counter(decision["status"] for decision in decisions)
        totals.update(count)
        manifest["categories"][tag] = {
            "full_rule_count": len(source),
            "portable_rule_count": len(portable),
            "clash_code": _shared_tag(tag),
            "shadowrocket_file": rocket,
            "shadowrocket_domainset": domainset,
            "shadowrocket_domainset_count": len(entries),
            "shadowrocket_script": script,
            "regexp": decisions,
            "files": files,
        }
    manifest["files"] = {name: {"bytes": len(content), "sha256": sha256(content)} for name, content in artifacts.items()}
    manifest["regexp_totals"] = {key: totals[key] for key in ("converted", "covered", "scripted", "unresolved")}
    artifacts["manifest.json"] = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode()
    return artifacts, manifest


def write_output(output, artifacts):
    previous_manifest = output / "manifest.json"
    previous_files = set()
    if previous_manifest.is_file():
        previous = json.loads(previous_manifest.read_text(encoding="utf-8"))
        previous_files = set(previous.get("files", {})) or {
            name for category in previous["categories"].values() for name in category["files"]
        }
    stale = previous_files - artifacts.keys()
    output_root = output.resolve()
    for name, data in artifacts.items():
        target = output / name
        if not target.resolve().is_relative_to(output_root):
            raise ValueError(f"generated path leaves the output directory: {name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and target.read_bytes() == data:
            continue
        temporary = target.with_suffix(target.suffix + ".tmp")
        temporary.write_bytes(data)
        temporary.replace(target)
    for name in stale:
        if not re.fullmatch(
            r"(?:mihomo-full|mihomo-portable|shadowrocket(?:/geoip|/regex|/inline)?)/[a-z0-9_!@-]+\.(?:list|txt|js)"
            r"|shadowrocket/domainset/[a-z0-9_!@-]+\.txt",
            name,
        ):
            continue
        target = output / name
        if target.resolve().is_relative_to(output_root):
            target.unlink(missing_ok=True)


def validate_publication(artifacts, status):
    if status["regexp_totals"]["unresolved"]:
        for tag, category in status["categories"].items():
            for rule in category["regexp"]:
                if rule["status"] == "unresolved":
                    print(f"{tag}: {rule['pattern']} ({rule['reason']})")
        raise SystemExit("Publication requires full GeoSite regexp coverage.")
    if status["new_script_categories"]:
        names = ", ".join(status["new_script_categories"])
        raise SystemExit(f"Refresh Shadowrocket profiles before adding script categories: {names}")
    if not artifacts.get(LEGACY_CN_DOMAINSET):
        raise SystemExit("Publication requires a complete CN DOMAIN-SET for the existing Shadowrocket URL.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", help="Full, immutable upstream commit")
    parser.add_argument("--snapshot", type=Path, help="Use a local GeoSite snapshot for verification")
    parser.add_argument("--geoip-snapshot", type=Path, help="Use a local GeoIP snapshot for the same revision")
    parser.add_argument("--output", type=Path, help="Output directory for the generated rules")
    parser.add_argument("--require-complete", action="store_true", help="Check regexp coverage and the legacy CN URL before writing")
    args = parser.parse_args()
    if (args.snapshot or args.geoip_snapshot) and not args.revision:
        parser.error("local snapshots need their upstream --revision")
    revision = args.revision or upstream_revision()
    if not REVISION.fullmatch(revision):
        parser.error("expected a 40-character Git SHA")
    data = args.snapshot.read_bytes() if args.snapshot else fetch_snapshot(revision, "geosite.dat")
    geoip = args.geoip_snapshot.read_bytes() if args.geoip_snapshot else fetch_snapshot(revision, "geoip.dat")
    selectors, overrides, script_categories = read_inputs()
    inline_regexp = json.loads((ROOT / "inline-regex.json").read_text(encoding="utf-8"))
    artifacts, status = assemble(data, geoip, revision, selectors, overrides, script_categories, inline_regexp)
    print(f"{len(selectors)} categories at {revision}")
    print(json.dumps(status["regexp_totals"]))
    if args.require_complete:
        validate_publication(artifacts, status)
    default_output = ROOT / ("rules" if args.require_complete else "preview")
    write_output(args.output or default_output, artifacts)


if __name__ == "__main__":
    main()
