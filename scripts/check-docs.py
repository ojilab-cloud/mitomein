# /// script
# requires-python = ">=3.11"
# dependencies = ["html5lib==1.1"]
# ///
"""Check the project document conventions and list accepted entries without running HTML."""

import argparse
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

import html5lib

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
KINDS = {
    "requirements": "requirement",
    "architecture": "architecture",
    "contracts": "contract",
    "development": "development",
    "verification": "verification",
    "operations": "operation",
}


def text(element):
    return " ".join("".join(element.itertext()).split())


def validate_entry(entry, section):
    kind = entry.get("data-kind")
    status = entry.get("data-status")
    if kind == "authoring-instruction":
        if status != "template":
            raise ValueError("authoring instructions must stay in template status")
    elif (
        section not in KINDS
        or kind != KINDS[section]
        or status not in {"draft", "accepted", "superseded"}
    ):
        raise ValueError(f"invalid article kind/status: {kind!r}/{status!r}")
    if not entry.get("id") or entry.find(".//article") is not None:
        raise ValueError(
            "each article needs its own id and cannot contain another article"
        )
    title = entry.find("h2")
    if title is None or not text(title) or not any(text(p) for p in entry.iter("p")):
        raise ValueError("article needs a nonempty h2 and paragraph")
    return text(title)


def check_link(path, href, ids):
    url = urlsplit(href)
    if url.scheme or url.netloc:
        return
    target = (path.parent / unquote(url.path)).resolve() if url.path else path
    if not target.is_relative_to(ROOT) or not target.is_file():
        raise ValueError(f"missing or out-of-repository file: {href}")
    if (
        url.fragment
        and target.suffix == ".html"
        and unquote(url.fragment) not in ids.get(target, set())
    ):
        raise ValueError(f"missing HTML target: {href}")


def check_entry_points():
    for section in (*KINDS, "requirements/console", "requirements/threat-model"):
        path = DOCS / section / "index.html"
        if not path.is_file():
            raise ValueError(f"missing entry point: {path.relative_to(ROOT)}")
    for directory, manifest in (("packages", "package.json"), ("crates", "Cargo.toml")):
        for package in sorted((ROOT / directory).glob(f"*/{manifest}")):
            readme = package.with_name("README.md")
            if not readme.is_file() or not readme.read_text(encoding="utf-8").strip():
                raise ValueError(f"missing package documentation: {readme.relative_to(ROOT)}")


def check():
    check_entry_points()
    ids = {}
    links = []
    accepted = []
    for path in sorted(DOCS.rglob("*.html")):
        name = path.relative_to(ROOT)
        try:
            parser = html5lib.HTMLParser(strict=True, namespaceHTMLElements=False)
            doc = parser.parse(path.read_text(encoding="utf-8"))
            if doc.find(".//base") is not None:
                raise ValueError("use relative links without a base element")
            ids[path] = set()
            for element in doc.iter():
                key = element.get("id")
                if key is not None:
                    if not key or any(c.isspace() for c in key) or key in ids[path]:
                        raise ValueError(f"invalid or duplicate id: {key!r}")
                    ids[path].add(key)
                if element.tag == "a" and "href" in element.attrib:
                    links.append((path, element.attrib["href"]))
                if element.tag != "article" and (
                    "data-kind" in element.attrib or "data-status" in element.attrib
                ):
                    raise ValueError(
                        "only articles may declare data-kind or data-status"
                    )
            if doc.find(".//article") is None:
                raise ValueError("expected at least one article")
            for entry in doc.iter("article"):
                title = validate_entry(entry, path.relative_to(DOCS).parts[0])
                if entry.get("data-status") == "accepted":
                    accepted.append(f"{name}#{entry.get('id')}\t{title}")
        except (html5lib.html5parser.ParseError, ValueError) as error:
            raise ValueError(f"{name}: {error}") from error

    # Links may target a document that sorts after the referring file.
    for path, href in links:
        try:
            check_link(path, href, ids)
        except ValueError as error:
            raise ValueError(f"{path.relative_to(ROOT)}: {error}") from error
    return accepted


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "--accepted", action="store_true", help="print accepted locations and titles"
    )
    args = cli.parse_args()
    try:
        entries = check()
    except ValueError as error:
        sys.exit(str(error))
    if args.accepted:
        for line in entries:
            print(line)
