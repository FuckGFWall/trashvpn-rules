"""Build auditable Mihomo MRS rule providers and a versioned client contract."""

import argparse
import concurrent.futures
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "MetaCubeX/meta-rules-dat"
UPSTREAM_REF = "meta"
COUNTRIES = {
    "cn": (("geolocation-cn", "tld-cn"), 2_500, 2_500, ("+.cn", "+.xn--fiqs8s", "+.baidu.com")),
    "ir": (("category-ir",), 80, 1_200, ("+.ir", "+.xn--mgba3a4f16a", "+.digikala.com")),
    "ru": (("category-ru",), 500, 12_000, ("+.ru", "+.su", "+.xn--p1ai", "+.vk.com")),
}
BASE_URL = "https://raw.githubusercontent.com/FuckGFWall/trashvpn-rules/rules"
MAX_FETCH = 8 * 1024 * 1024
MIN_RETAIN_PERCENT = 65
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
DOMAIN = re.compile(rf"{LABEL}(?:\.{LABEL})*", re.ASCII)
UNSAFE_SUFFIXES = frozenset(("com", "net", "org", "edu", "gov", "io", "app", "dev", "cloud"))


def encode_json(item):
    return (json.dumps(item, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def fetch(url):
    for attempt in range(3):
        try:
            with urlopen(Request(url, headers={"User-Agent": "TrashVPN-Rule-Builder"}), timeout=35) as response:
                data = response.read(MAX_FETCH + 1)
            if not data or len(data) > MAX_FETCH:
                raise ValueError(f"Unexpected download size for {url}")
            return data
        except (HTTPError, URLError, TimeoutError) as err:
            if attempt == 2 or (isinstance(err, HTTPError) and err.code < 500 and err.code != 429):
                raise
            time.sleep(2 ** (attempt + 1))


def upstream_commit():
    url = f"https://api.github.com/repos/{UPSTREAM}/branches/{UPSTREAM_REF}"
    return valid_sha(json.loads(fetch(url))["commit"]["sha"])


def valid_sha(value):
    if not re.fullmatch(r"[a-f0-9]{40}", value):
        raise ValueError("Expected a full 40-character upstream commit SHA")
    return value


def parse_rules(data, behavior, *, country=False):
    if behavior not in ("domain", "ipcidr"):
        raise ValueError(f"Unsupported provider behavior: {behavior}")
    normalized = set()
    for n, raw in enumerate(data.decode("utf-8-sig").splitlines(), 1):
        line = raw.partition("#")[0].strip().lower()
        if not line:
            continue
        if behavior == "domain":
            host = line.removeprefix("+.")
            if len(host) > 253 or not DOMAIN.fullmatch(host):
                raise ValueError(f"Invalid MRS domain on line {n}: {line[:120]!r}")
            if line.startswith("+.") and host in UNSAFE_SUFFIXES:
                raise ValueError(f"Refusing overbroad domain suffix {line!r}")
        else:
            if "/" not in line:
                raise ValueError(f"Expected explicit CIDR on line {n}: {line[:120]!r}")
            net = ipaddress.ip_network(line, strict=True)
            if net.prefixlen < (8 if net.version == 4 else 7) or (
                country and net.prefixlen < (8 if net.version == 4 else 16)
            ):
                raise ValueError(f"Refusing overbroad CIDR {line!r}")
            line = str(net)
        normalized.add(line)
    return sorted(normalized)


def check_size(name, rows, minimum, previous_count=0):
    if len(rows) < minimum or len(rows) * 100 < previous_count * MIN_RETAIN_PERCENT:
        raise ValueError(f"{name}: got {len(rows)} rules; minimum {minimum}, previous {previous_count}")


def address_coverage(rows):
    networks = [ipaddress.ip_network(row) for row in rows]
    return tuple(tuple(ipaddress.collapse_addresses(n for n in networks if n.version == version))
                 for version in (4, 6))


def compile_rules(mihomo, target, behavior, rows, scratch):
    target.parent.mkdir(parents=True, exist_ok=True)
    text_path = scratch / "input.txt"
    restored_path = scratch / "restored.txt"
    text_path.write_bytes(("\n".join(rows) + "\n").encode("ascii"))
    subprocess.run([mihomo, "convert-ruleset", behavior, "text", text_path, target], check=True, timeout=90)
    data = target.read_bytes()
    if not data.startswith(ZSTD_MAGIC) or len(data) <= len(ZSTD_MAGIC):
        raise ValueError(f"Mihomo did not produce a valid MRS: {target}")
    subprocess.run([mihomo, "convert-ruleset", behavior, "mrs", target, restored_path], check=True, timeout=90)
    restored = parse_rules(restored_path.read_bytes(), behavior)
    matches = restored == rows if behavior == "domain" else address_coverage(restored) == address_coverage(rows)
    if not matches:
        raise ValueError(f"Mihomo round-trip changed the rule coverage: {target}")
    return data


def profile(country):
    return [
        ("vpn-domain", "common/vpn-domain.mrs", "VPN", False),
        ("lan-domain", "common/lan-domain.mrs", "DIRECT", False),
        ("lan-ip", "common/lan-ip.mrs", "DIRECT", True),
        (f"{country}-domain", f"{country}/local-domain.mrs", "DIRECT", False),
        (f"{country}-ip", f"{country}/local-ip.mrs", "DIRECT", True),
    ]


def render_profile(country, providers, base_url=BASE_URL):
    lines = ["# Merge into an existing config; VPN is the client's actual tunnel/group.",
             "mode: rule", "rule-providers:"]
    rules = []
    for name, path, target, no_resolve in profile(country):
        key = f"trashvpn-{name}"
        lines.extend((f"  {key}:", "    type: http", f"    behavior: {providers[path]['behavior']}",
                      "    format: mrs", f'    url: "{base_url}/{path}"',
                      f"    path: ./trashvpn-rules/{path}", "    interval: 86400"))
        rules.append(f"  - RULE-SET,{key},{target}" + (",no-resolve" if no_resolve else ""))
    return ("\n".join(lines + ["rules:"] + rules + ["  - MATCH,VPN", ""])).encode("utf-8")


def build(output, mihomo, commit, previous=None):
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError(f"Output must be a new or empty directory: {output}")
    output.mkdir(parents=True, exist_ok=True)
    previous_providers = {}
    if previous is not None:
        if previous.get("schema_version") != 1:
            raise ValueError("Unsupported schema in previously published manifest")
        previous_providers = previous["providers"]

    providers = {}
    source = f"https://raw.githubusercontent.com/{UPSTREAM}/{commit}"
    jobs = {}
    for country, (geosites, domain_min, ip_min, markers) in COUNTRIES.items():
        jobs[f"{country}/local-domain.mrs"] = ("domain", tuple(f"geo/geosite/{name}.list" for name in geosites),
                                               domain_min, markers)
        jobs[f"{country}/local-ip.mrs"] = ("ipcidr", (f"geo/geoip/{country}.list",), ip_min, ())
    upstream_paths = sorted({path for _, paths, _, _ in jobs.values() for path in paths})
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        downloads = dict(zip(upstream_paths, pool.map(fetch, (f"{source}/{path}" for path in upstream_paths))))

    def add(path, behavior, inputs, minimum, markers=(), country=False):
        combined = set()
        sources = []
        for origin, source_path, data in inputs:
            try:
                combined.update(parse_rules(data, behavior, country=country))
            except ValueError as err:
                raise ValueError(f"{source_path}: {err}") from err
            sources.append({"origin": origin, "path": source_path, "sha256": sha256(data)})
        rows = sorted(combined)
        count = previous_providers[path]["entries"] if previous is not None else 0
        check_size(path, rows, minimum, count)
        missing = set(markers).difference(rows)
        if missing:
            raise ValueError(f"{path}: missing required rules: {sorted(missing)}")
        if country and behavior == "ipcidr" and {":" in row for row in rows} != {False, True}:
            raise ValueError(f"{path}: need both IPv4 and IPv6")
        artifact = compile_rules(mihomo, output / path, behavior, rows, scratch)
        providers[path] = {"behavior": behavior, "format": "mrs", "entries": len(rows), "bytes": len(artifact),
                           "sha256": sha256(artifact), "sources": sources}
        print(f"{path}: {len(rows):,} entries, {len(artifact):,} bytes", flush=True)

    with tempfile.TemporaryDirectory(prefix="trashvpn-build-") as temp:
        scratch = Path(temp)
        for name, behavior in (("lan-domain", "domain"), ("lan-ip", "ipcidr"), ("vpn-domain", "domain")):
            local_path = f"data/{name}.txt"
            add(f"common/{name}.mrs", behavior, [("repository", local_path, (ROOT / local_path).read_bytes())], 1)
        for path, (behavior, upstream_paths, minimum, markers) in jobs.items():
            inputs = [("upstream", item, downloads[item]) for item in upstream_paths]
            if path == "cn/local-domain.mrs":
                local_path = "data/cn-extra-domain.txt"
                inputs.append(("repository", local_path, (ROOT / local_path).read_bytes()))
            add(path, behavior, inputs, minimum, markers, country=True)

    (output / "profiles").mkdir()
    profiles = {}
    for country in COUNTRIES:
        path = f"profiles/{country}.yaml"
        fragment = render_profile(country, providers)
        (output / path).write_bytes(fragment)
        profiles[country] = {"providers": [item[1] for item in profile(country)],
                             "mihomo_fragment": path, "fragment_sha256": sha256(fragment)}

    notices = {}
    (output / "licenses").mkdir()
    for name in ("LICENSE", "NOTICE.md", "licenses/domain-list-community-MIT.txt", "licenses/geoip-CC-BY-SA-4.0.txt"):
        data = (ROOT / name).read_bytes()
        (output / name).write_bytes(data)
        notices[name] = sha256(data)
    manifest = {"schema_version": 1, "countries": profiles, "providers": providers, "notices": notices}
    # Compare actual output/inputs, not the upstream branch's daily commit churn.
    manifest["revision"] = sha256(encode_json(manifest))
    manifest["upstream"] = {"repository": f"https://github.com/{UPSTREAM}", "ref": UPSTREAM_REF, "commit": commit}
    (output / "manifest.json").write_bytes(encode_json(manifest))
    print(f"Rules revision: {manifest['revision']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mihomo", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--previous", type=Path, help="previous published manifest (optional on first build)")
    parser.add_argument("--upstream-commit", type=valid_sha, help="use a pinned upstream snapshot instead of the latest")
    args = parser.parse_args()
    previous = json.loads(args.previous.read_bytes()) if args.previous is not None else None
    build(args.output.resolve(), str(args.mihomo.resolve()), args.upstream_commit or upstream_commit(), previous)


if __name__ == "__main__":
    main()
