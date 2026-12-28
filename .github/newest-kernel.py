#!/usr/bin/env python3
"""Prints the newest kernel of a series that tests/vm/run.sh can download, such as v6.1.196.

Usage: .github/newest-kernel.py SERIES   (such as 6.1, or "stable" for the latest one)
"""

import json
import re
import sys
import urllib.request

RELEASES = "https://www.kernel.org/releases.json"
BUILDS = "https://kernel.ubuntu.com/mainline/"
# virtme-ng needs both. If a build has failed, its directory exists without them.
PACKAGES = {"image-unsigned", "modules"}
PACKAGE = r'href="amd64/linux-([a-z-]+)-[0-9][^"/]*-generic_[^"/]*_amd64\.deb"'


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read().decode()


def parse(text):
    """The numbers of a release, or None. Only these are used of what is downloaded,
    because the result ends up in commands."""
    match = re.fullmatch(r"([0-9]{1,4})\.([0-9]{1,4})(?:\.([0-9]{1,4}))?", text)
    return match and tuple(int(number or 0) for number in match.groups())


def name(version):
    major, minor, update = version
    return f"v{major}.{minor}" + (f".{update}" if update else "")


def newest_release(series):
    releases = json.loads(fetch(RELEASES))["releases"]
    if series == "stable":
        releases = [release for release in releases if release["moniker"] == "stable"]
    versions = [parse(release["version"]) for release in releases]
    versions = [version for version in versions if version]
    if series != "stable":
        versions = [version for version in versions if version[:2] == parse(series)[:2]]
    if not versions:
        sys.exit(f"kernel.org does not list a release of {series}")
    return max(versions)


def has_packages(version):
    page = fetch(f"{BUILDS}{name(version)}/")
    return PACKAGES <= set(re.findall(PACKAGE, page))


def main():
    series = sys.argv[1]
    if series != "stable" and not parse(series):
        sys.exit(f"{series!r} is not a series")
    newest = newest_release(series)
    print(f"{series}: the newest release is {name(newest)}", file=sys.stderr)
    listed = re.findall(r'href="v([0-9.]+)/"', fetch(BUILDS))
    listed = {version for version in map(parse, listed) if version}
    if newest not in listed:
        print(f"{name(newest)} has no build", file=sys.stderr)
    for version in sorted(listed, reverse=True):
        if version[:2] != newest[:2] or version > newest:
            continue
        if has_packages(version):
            print(f"chosen: {name(version)}", file=sys.stderr)
            print(name(version))
            return
        print(f"the build of {name(version)} has no packages", file=sys.stderr)
    sys.exit(f"there is no build of {series} that can be used")


main()
