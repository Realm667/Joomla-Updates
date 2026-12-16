"""Run in the public distribution repository with its own GITHUB_TOKEN."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from channel import CC, SUITE, check, files, verify


def gh(*args):
    subprocess.run(['gh', 'release', *args], check=True)


def archive(site, revision):
    for app, v in verify(site).items():
        tag = f'{app}-v{v}'
        paths = ([site / app / f'pkg_dgmsuite-{v}.zip'] if app == SUITE else [
            site / app / f'pkg_npcc/releases/pkg_npcc-{v}.zip',
            site / app / f'wordpress/releases/consent-control-wordpress-{v}.zip'])
        title = ('DGM Plugin Suite ' if app == SUITE else 'DGM Consent Control ') + v
        log = site / app / 'changelog.xml'
        note = title
        if log.exists():
            note = next((e.findtext('note/item') for e in ET.parse(log).findall('changelog')
                         if e.findtext('version') == v), title)
        hashes = ''.join(hashlib.sha256(p.read_bytes()).hexdigest() + '  ' + p.name + '\n' for p in paths)
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            sums = folder / 'SHA256SUMS.txt'
            sums.write_text(hashes, encoding='utf8')
            exists = subprocess.run(['gh', 'release', 'view', tag], stdout=subprocess.DEVNULL).returncode == 0
            if not exists:
                gh('create', tag, *map(str, paths), str(sums), '--target', revision,
                   '--title', title, '--notes', note, '--latest=false')
            gh('download', tag, '--dir', str(folder / 'downloads'))
            for p in [*paths, sums]:
                check((folder / 'downloads' / p.name).read_bytes() == p.read_bytes(), 'Asset changed ' + p.name)


def first_phase(site, previous, target):
    """Ship new binaries with the previous feeds. Bootstrap only from the frozen baseline."""
    verify(site)
    if not previous.is_dir():
        verify(site, baseline=True)
        shutil.copytree(site, target)
        return
    old, new = verify(previous), verify(site)
    before, after = files(previous), files(site)
    check(before.keys() <= after.keys(), 'Removed paths')
    for key in before:
        if key.endswith('.zip'):
            check(before[key] == after[key], 'Existing release changed')
    from channel import version
    check(all(version(new[k]) >= version(v) for k, v in old.items()), 'Downgrade')
    shutil.copytree(previous, target)
    for key in after.keys() - before.keys():
        if key.endswith('.zip'):
            (target / key).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(site / key, target / key)
    verify(target)


if __name__ == '__main__':
    import sys
    if sys.argv[1] == 'archive':
        archive(Path('site'), sys.argv[2])
    elif sys.argv[1] == 'stage':
        first_phase(Path('site'), Path('previous/site'), Path('stage'))
    else:
        raise SystemExit(2)
