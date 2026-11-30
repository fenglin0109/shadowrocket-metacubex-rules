"""Capture ordered Clash routes and render a local Shadowrocket profile."""

import argparse
import hashlib
import ipaddress
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import quote, urlsplit

from regex_rules import shadowrocket_script

ROOT = Path(__file__).resolve().parent
SECTION = re.compile(r"(?m)^\[([^\]\r\n]+)\][ \t]*$")
PROCESS_RULES = {"PROCESS-NAME", "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD"}
NATIVE = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "DST-PORT"}
POLICY_NAMES = {"Apple Intelligence": "Apple_Intelligence", "PROXY": "Clash_PROXY"}
BUILT_INS = {"DIRECT", "PROXY", "REJECT", "REJECT-DROP", "REJECT-NO-DROP"}
INNER_UPDATE = "AND,((IN-TYPE,INNER),(DOMAIN,fastly.jsdelivr.net)),DIRECT"


def load_yaml(path):
    try:
        import yaml
    except ImportError as error:
        raise SystemExit("Install PyYAML for local profile rendering: python -m pip install PyYAML") from error
    return yaml.safe_load(path.read_text(encoding="utf-8-sig"))


def read_routing(path):
    return [
        line.strip() for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def capture(source, output):
    profile = load_yaml(source)
    routes = profile.get("rules")
    if not isinstance(routes, list) or not routes or not all(isinstance(row, str) for row in routes):
        raise ValueError("Clash profile must contain a nonempty list of rules")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8", newline="\n") as file:
        file.write("\n".join(routes) + "\n")
    return len(routes)


def base_url(value):
    url = urlsplit(value)
    if url.scheme not in ("http", "https") or not url.hostname or url.query or url.fragment or url.username:
        raise ValueError("expected an HTTP(S) base URL with no credentials, query or fragment")
    if any(char.isspace() or char == "," for char in value):
        raise ValueError("base URL contains a rule delimiter")
    return value.rstrip("/")


def resource(base, path):
    return base + "/" + quote(path, safe="/")


def change_cidr_type(kind, value):
    if kind not in ("IP-CIDR", "IP-CIDR6"):
        return kind
    return "IP-CIDR6" if ipaddress.ip_network(value, strict=False).version == 6 else "IP-CIDR"


def convert_native(kind, value, options=()):
    if options and (kind not in ("IP-CIDR", "IP-CIDR6") or tuple(options) != ("no-resolve",)):
        raise ValueError(f"unsupported rule options: {kind} {options!r}")
    if not value:
        raise ValueError(f"missing value for {kind}")
    return ",".join((change_cidr_type(kind, value), value, *options))


def conditions(payload):
    if not (payload.startswith("((") and payload.endswith("))")):
        raise ValueError("expected nested AND condition list")
    body = payload[1:-1]
    parts = re.findall(r"\(([^()]+)\)", body)
    if ",".join(f"({part})" for part in parts) != body:
        raise ValueError("unsupported nested conditions")
    rows = [()]
    for part in parts:
        kind, value, *options = part.split(",")
        if kind == "NETWORK" and value in ("TCP", "UDP") and not options:
            alternatives = [f"PROTOCOL,{value}"]
        elif kind == "DST-PORT" and "-" in value and not options:
            first, last = map(int, value.split("-"))
            if not (1 <= first <= last <= 65535) or last - first > 31:
                raise ValueError("need an iOS translation for this port range")
            alternatives = [f"DST-PORT,{port}" for port in range(first, last + 1)]
        elif kind in NATIVE:
            alternatives = [convert_native(kind, value, options)]
        else:
            raise ValueError(f"unsupported AND condition: {kind}")
        if len(rows) * len(alternatives) > 32:
            raise ValueError("AND contains too many expanded conditions")
        rows = [(*row, f"({condition})") for row in rows for condition in alternatives]
    return ["AND,(" + ",".join(row) + ")" for row in rows]


def translate(routes, manifest, dataset_url):
    categories = manifest["categories"]
    ip_categories = manifest["geoip"]
    inline_regexp = manifest.get("inline_regexp", {})
    iphone, scripts, local_scripts, exceptions = [], {}, {}, []
    for number, rule in enumerate(routes, 1):
        try:
            kind, remainder = rule.split(",", 1)
            if kind in ("AND", "DOMAIN-REGEX"):
                value, policy = remainder.rsplit(",", 1)
                options = []
            elif kind == "MATCH":
                value, policy, options = "", remainder, []
            else:
                value, policy, *options = remainder.split(",")
            if not policy or "," in policy:
                raise ValueError("missing or invalid policy")
            if kind == "MATCH" and number != len(routes):
                raise ValueError("MATCH must be the last route")
            sr_policy = POLICY_NAMES.get(policy, policy)
            if kind == "GEOSITE" and not options:
                category = categories[value.lower()]
                rows = [f"RULE-SET,{resource(dataset_url, category['shadowrocket_file'])}"]
                if category["shadowrocket_script"]:
                    name = "geosite-" + value.lower().replace("@", "-attr-")
                    scripts[name] = resource(dataset_url, category["shadowrocket_script"])
                    rows.append(f"SCRIPT,{name}")
            elif kind == "GEOIP":
                category = ip_categories[value.lower()]
                if options != (["no-resolve"] if category["no_resolve"] else []):
                    raise ValueError("GeoIP no-resolve differs from the synced dataset")
                rows = [f"RULE-SET,{resource(dataset_url, category['file'])}"]
            elif kind in PROCESS_RULES or rule == INNER_UPDATE:
                exceptions.append({"route": number, "type": kind, "reason": "Clash-only process or inbound metadata"})
                rows = []
            elif kind == "DOMAIN-REGEX":
                key = hashlib.sha256(value.encode()).hexdigest()[:16]
                name = f"inline-{key}"
                if value in inline_regexp:
                    scripts[name] = resource(dataset_url, inline_regexp[value])
                else:
                    local_scripts[name] = shadowrocket_script([value], ignore_case=True)
                    scripts[name] = name + ".js"
                rows = [f"SCRIPT,{name}"]
            elif kind == "MATCH":
                rows = ["FINAL"]
            elif kind == "AND":
                rows = conditions(value)
            elif kind in NATIVE:
                native = convert_native(kind, value, options)
                if options:
                    native = native.removesuffix(",no-resolve")
                rows = [native]
            else:
                raise ValueError(f"unsupported route type: {kind}")
            trailing = ",no-resolve" if options else ""
            iphone.extend((f"{row},{sr_policy}{trailing}", sr_policy) for row in rows)
        except (KeyError, ValueError) as error:
            raise ValueError(f"Ordered route {number}: {error}") from error
    if not routes or not routes[-1].startswith("MATCH,"):
        raise ValueError("ordered list must end with MATCH")
    return iphone, scripts, local_scripts, exceptions


def edit_shadowrocket(template, iphone, scripts, clash_proxy):
    sections = list(SECTION.finditer(template))
    parts = {}
    for index, match in enumerate(sections):
        end = sections[index + 1].start() if index + 1 < len(sections) else len(template)
        name = match[1]
        if name in parts:
            raise ValueError(f"duplicate section: [{name}]")
        parts[name] = template[match.end():end]
    if not sections or "Rule" not in parts or "Proxy Group" not in parts:
        raise ValueError("Shadowrocket template needs [Rule] and [Proxy Group]")
    if re.search(r"(?im)^\s*include\s*=", parts["Rule"]):
        raise ValueError("merge [Rule] includes into the ordered list before rendering")
    groups = {
        line.split("=", 1)[0].strip()
        for name in ("Proxy Group", "Proxy") for line in parts.get(name, "").splitlines()
        if "=" in line and not line.lstrip().startswith(("#", ";"))
    }
    if "Clash_PROXY" in groups:
        raise ValueError("Clash_PROXY is reserved for the generated alias of Clash's PROXY group")
    if not clash_proxy or set(clash_proxy) - groups - BUILT_INS:
        raise ValueError("Shadowrocket template lacks the choices in Clash's PROXY group")
    if any("," in choice or "=" in choice or "\n" in choice for choice in clash_proxy):
        raise ValueError("unsupported name in Clash's PROXY group")
    groups.add("Clash_PROXY")
    missing = sorted({policy for _, policy in iphone} - groups - BUILT_INS)
    if missing:
        raise ValueError(f"Shadowrocket template lacks policies: {', '.join(missing)}")
    parts["Proxy Group"] = (
        "\nClash_PROXY = select," + ",".join(clash_proxy)
        + ",policy-select-name=" + clash_proxy[0] + "\n" + parts["Proxy Group"].lstrip("\n")
    )
    parts["Rule"] = "\n" + "\n".join(row for row, _ in iphone) + "\n\n"
    if scripts:
        existing = parts.get("Script", "\n").rstrip("\n")
        names = {line.split("=", 1)[0].strip() for line in existing.splitlines() if "=" in line}
        if names.intersection(scripts):
            raise ValueError("Shadowrocket template already has a generated script name")
        declarations = "\n".join(
            f"{name} = type=rule,engine=jsc,script-path={location}" for name, location in scripts.items()
        )
        parts["Script"] = existing + "\n" + declarations + "\n\n"
    return template[:sections[0].start()] + "".join(f"[{name}]{body}" for name, body in parts.items())


def render(args):
    profile = load_yaml(args.clash)
    template = args.shadowrocket.read_text(encoding="utf-8-sig")
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if manifest["regexp_totals"]["unresolved"]:
        raise ValueError("manifest has untranslated GeoSite patterns")
    dataset = base_url(args.base_url)
    routes = read_routing(args.routing)
    iphone, scripts, local_scripts, exceptions = translate(routes, manifest, dataset)
    proxy_group = next(group for group in profile["proxy-groups"] if group["name"] == "PROXY")
    rocket_config = edit_shadowrocket(template, iphone, scripts, proxy_group["proxies"])
    if {args.clash.resolve(), args.shadowrocket.resolve(), args.routing.resolve()} & {
        (args.output / name).resolve() for name in ("shadowrocket.conf", "route-audit.json")
    }:
        raise ValueError("use a separate output directory for candidate profiles")
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "shadowrocket.conf").write_text(rocket_config, encoding="utf-8", newline="\n")
    if local_scripts:
        (args.output / "scripts").mkdir(exist_ok=True)
        for name, script in local_scripts.items():
            (args.output / "scripts" / f"{name}.js").write_bytes(script)
    report = {
        "revision": manifest["source"]["revision"],
        "clash_routes": len(routes),
        "shadowrocket_routes": len(iphone),
        "types_skipped_on_ios": dict(Counter(row["type"] for row in exceptions)),
        "ios_exceptions": exceptions,
        "policy_names": POLICY_NAMES,
        "generated_inline_scripts": sorted(local_scripts),
    }
    (args.output / "route-audit.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({name: report[name] for name in ("clash_routes", "shadowrocket_routes", "types_skipped_on_ios")}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    operations = parser.add_subparsers(dest="operation", required=True)
    snapshot = operations.add_parser("capture", help="capture the routing order from the current Clash YAML")
    snapshot.add_argument("--clash", required=True, type=Path)
    snapshot.add_argument("--output", type=Path, default=ROOT / "local" / "routing.list")
    candidate = operations.add_parser("render", help="generate a local Shadowrocket profile from the saved route list")
    candidate.add_argument("--clash", required=True, type=Path)
    candidate.add_argument("--shadowrocket", required=True, type=Path)
    candidate.add_argument("--base-url", required=True)
    candidate.add_argument("--routing", type=Path, default=ROOT / "local" / "routing.list")
    candidate.add_argument("--manifest", type=Path, default=ROOT / "preview" / "manifest.json")
    candidate.add_argument("--output", type=Path, default=ROOT / "local" / "candidate")
    args = parser.parse_args()
    if args.operation == "capture":
        print(f"Captured {capture(args.clash, args.output)} rules")
    else:
        render(args)


if __name__ == "__main__":
    main()
