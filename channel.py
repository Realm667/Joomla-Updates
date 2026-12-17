"""Verify the complete static channel. No redirects, no secrets, no CMS writes."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import time
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

BASE = 'https://plugins.dg-media.com/'
LEGACY_BASE = 'https://plugins.pulswerk.net/'
# The old server now supplies one-time migration feeds. Restore the initial
# inventory only from the public revision before the first channel release.
SNAPSHOT = 'https://raw.githubusercontent.com/Realm667/Joomla-Updates/62e4ac66b5bf0658e1b19e4eaf6f23476e693312/site/'
SUITE = 'dgm-plugin-suite'
CC = 'dgm-consent-control'
OLD = 'nicepagecustomconsent'
INDEXES = {'index.htm', 'index.html'}
INDEX_HASH = 'aa058520b03fc672b3e502939a4689b069382208fda291fe45f0877a56eb9886'
PIN = json.loads(Path(__file__).with_name('inventory.json').read_text('utf8'))
SHA = lambda data: hashlib.sha256(data).hexdigest()
V = r'(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)'
ZIP = re.compile(rf'(?:{SUITE}/pkg_dgmsuite-|{CC}/pkg_npcc/releases/pkg_npcc-|{CC}/wordpress/releases/consent-control-wordpress-){V}\.zip')
XML = {f'{SUITE}/updates.xml': ('pkg_dgmsuite', 'package')}
for prefix in (CC, OLD):
    XML[f'{prefix}/pkg_npcc/updates.xml'] = ('pkg_npcc', 'package')
    for leaf in ('updates.xml', 'updates-licensed.xml'):
        XML[f'{prefix}/{leaf}'] = ('nicepagecustomconsent', 'plugin')
CHANGELOGS = {f'{app}/changelog.xml' for app in (SUITE, CC)}
MUTABLE = set(XML) | {f'{CC}/wordpress/updates.json'}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def version(value):
    check(re.fullmatch(V, value), f'Invalid stable version: {value!r}')
    return tuple(map(int, value.split('.')))


# Only these Joomla schema files may be distributed. Keep existing digests
# when adding migrations so previously published packages remain verifiable.
MENU_SQL = {
    'sql/install.sql': {'de404438d780e17a2b39a16e65bf3fbdc3fbb25f5a311dd30588c9e4411045ed'},
    'sql/uninstall.sql': {'34eb54d9b0ae07f82a71ae5caab8b42abc077ac6b0359906d65b0c4c20845a4b'},
    'sql/updates/1.9.1.sql': {'96f79344505c37e800537358576a67f70f8442e73f2a09de155fde063b05546a'},
    'sql/updates/1.11.0.sql': {'a1fb95650fc766e6555e356df50bd4b50c82ddc364425707bfef7a56aeba516e'},
}


def safe_zip(data, package='', nested=()):
    depth = len(nested)
    check(depth < 3, 'Nested ZIP depth')
    legacy = depth == 0 and SHA(data) == PIN['nicepagecustomconsent/releases/plg_system_nicepagecustomconsent-1.0.19.zip']
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = [m.orig_filename.replace('\\', '/') for m in archive.infolist()]
        check(names and len(set(names)) == len(names), 'Empty or duplicate ZIP entries')
        check(sum(m.file_size for m in archive.infolist()) < 50_000_000, 'Oversized ZIP')
        for m in archive.infolist():
            # Windows zipfile normalises backslashes, Linux preserves them. Only
            # this pinned legacy ZIP can use them. Never extract or rewrite it.
            raw = m.orig_filename
            check('\x00' not in raw and (legacy or '\\' not in raw), 'ZIP separator: ' + raw)
            name = raw.replace('\\', '/')
            p = PurePosixPath(name)
            check(not p.is_absolute() and '\\' not in name and ':' not in name and
                  not any(x.startswith('.') for x in p.parts) and
                  (m.external_attr >> 28) != 10, 'Unexpected ZIP entry: ' + name)
            check(p.suffix.lower() not in {'.key', '.pem', '.log', '.bak', '.pfx'}, name)
            content = archive.read(m)
            if p.suffix.lower() == '.sql':
                check(re.fullmatch(rf'{SUITE}/pkg_dgmsuite-{V}\.zip', package)
                      and nested == ('packages/plg_system_dgmmenupassword.zip',)
                      and SHA(content.replace(b'\r\n', b'\n')) in MENU_SQL.get(name, ()),
                      'Unexpected SQL: ' + name)
            check(not re.search(rb'-----BEGIN [\w ]*PRIVATE KEY|github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{36}', content), name)
            if name.endswith('.zip'):
                safe_zip(content, package, nested + (name,))


def files(site):
    result = {}
    for p in site.rglob('*'):
        check(not p.is_symlink(), 'Symlink: ' + str(p))
        if p.is_file():
            key = p.relative_to(site).as_posix()
            check(key in INDEXES or key in PIN or key in CHANGELOGS or ZIP.fullmatch(key), 'Unexpected public file: ' + key)
            result[key] = SHA(p.read_bytes())
            if key in INDEXES:
                check(result[key] == INDEX_HASH, 'Unexpected landing page: ' + key)
    return result


def verify(site, baseline=False):
    items = files(site)
    check(PIN.keys() <= items.keys(), 'Missing historical paths: ' + str(PIN.keys() - items.keys()))
    if baseline:
        check({k: v for k, v in items.items() if k not in INDEXES} == PIN, 'Baseline mismatch')
    for k, h in PIN.items():
        if k not in MUTABLE:
            check(items[k] == h, 'Frozen file changed: ' + k)
    for k in items:
        if k.endswith('.zip'):
            safe_zip((site / k).read_bytes(), k)
    versions = {}
    for k, (element, kind) in XML.items():
        root = ET.parse(site / k).getroot()
        check(root.tag == 'updates' and len(root) == 1 and root[0].tag == 'update', k)
        u = root[0]
        v = u.findtext('version', '')
        app = SUITE if element == 'pkg_dgmsuite' else CC
        check(version(v) >= version('1.8.3' if app == SUITE else '2.0.5'), 'Downgrade ' + k)
        check(versions.setdefault(app, v) == v, 'Split versions ' + k)
        check(u.findtext('element') == element and u.findtext('type') == kind and
              u.findtext('client') == 'site' and u.findtext('tags/tag') == 'stable', k)
        check(u.findtext('folder') == ('system' if kind == 'plugin' else None), k)
        pkg = f'{SUITE}/pkg_dgmsuite-{v}.zip' if app == SUITE else f'{CC}/pkg_npcc/releases/pkg_npcc-{v}.zip'
        origin = LEGACY_BASE if (app, v) in {(SUITE, '1.8.3'), (CC, '2.0.5')} else BASE
        if origin == LEGACY_BASE:
            check(items[k] == PIN[k], 'Legacy feed changed: ' + k)
        check(len(u.findall('downloads/downloadurl')) == 1 and u.findtext('downloads/downloadurl') == origin + pkg, k)
        check(u.findtext('sha256') == items[pkg], 'Wrong digest ' + k)
        log = u.findtext('changelogurl')
        if log is not None:
            check(log == origin + app + '/changelog.xml', k)
            entries = ET.parse(site / app / 'changelog.xml').findall('changelog')
            check(any(x.findtext('version') == v and x.findtext('element') == element and
                      x.findtext('type') == kind and x.findtext('note/item') for x in entries), k)
        with zipfile.ZipFile(site / pkg) as z:
            name = 'pkg_dgmsuite.xml' if app == SUITE else 'pkg_npcc.xml'
            manifest = ET.fromstring(z.read(name))
            check(manifest.findtext('version') == v and manifest.findtext('updateservers/server') ==
                  origin + app + ('/updates.xml' if app == SUITE else '/pkg_npcc/updates.xml'), k)
    for app, v in [(OLD, '2.0.3'), (CC, versions[CC])]:
        wp = json.loads((site / app / 'wordpress/updates.json').read_bytes())
        key = f'{app}/wordpress/releases/consent-control-wordpress-{v}.zip'
        origin = LEGACY_BASE if app == OLD or v == '2.0.5' else BASE
        if origin == LEGACY_BASE:
            check(items[app + '/wordpress/updates.json'] == PIN[app + '/wordpress/updates.json'], 'Legacy JSON changed')
        check(wp['slug'] == 'consent-control' and wp['version'] == v and
              wp['package'] == origin + key and wp['sha256'] == items[key], 'WP mismatch ' + app)
    print('Verified', len(items), 'paths', versions, 'legacy WordPress 2.0.3')
    return versions


class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError('Redirect not allowed')


def download(base, key, digest):
    check(base.startswith('https://') and base.endswith('/'), 'Invalid HTTPS root')
    url = base + key
    with urllib.request.build_opener(Direct()).open(url, timeout=30) as r:
        data = r.read(12_000_000)
        check(r.status == 200 and r.url == url and SHA(data) == digest, 'HTTP/hash: ' + key)
        if key.endswith('.zip'):
            disposition = r.headers.get_filename()
            check(disposition in (None, PurePosixPath(key).name), 'ZIP filename: ' + key)
        return data


def mirror(site):
    site.mkdir(parents=True, exist_ok=True)
    for key, digest in PIN.items():
        path = site / key
        if not path.exists():
            data = download(SNAPSHOT, key, digest)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as f:
                f.write(data)
    verify(site, baseline=True)


def probe(site, base, retries):
    verify(site)
    pending = files(site)
    for attempt in range(retries):
        for key, digest in list(pending.items()):
            try:
                download(base, key, digest)
                del pending[key]
            except (OSError, ValueError) as error:
                print(key, error)
        if not pending:
            print('All public files HTTP 200 without redirects, SHA-256 verified')
            return
        if attempt + 1 < retries:
            time.sleep(15)
    raise RuntimeError(f'Failed HTTP checks: {list(pending)}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['mirror', 'verify', 'probe'])
    parser.add_argument('site', type=Path)
    parser.add_argument('--base', default=BASE)
    parser.add_argument('--tries', type=int, default=1)
    args = parser.parse_args()
    if args.action == 'mirror':
        mirror(args.site)
    elif args.action == 'verify':
        verify(args.site)
    else:
        probe(args.site, args.base, args.tries)
