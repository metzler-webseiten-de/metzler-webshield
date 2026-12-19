"""Builds the release ZIPs of Metzler Webshield into dist/, the same steps and checks as bin/build.sh,
without the zip command (Windows). Usage: bin/build.bat, or python bin/build.py
  metzler-webshield-selfhosted.zip  with the self-hosted updater
  metzler-webshield-wporg.zip       for WordPress.org: updater and partner files, Update URI header and @selfhosted blocks removed
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, 'dist')
SLUG = 'metzler-webshield'
EXCLUDE = re.compile(r'^(bin/|dist/|tests/|\.github/|\.gitignore$|\.idea/)')
GUARD_PHP = re.compile(r'Update URI|Metzler_Webshield_Updater|Metzler_Webshield_Partner|partner_code|@selfhosted')
GUARD_README = re.compile(r'partner|@selfhosted')


def sources():
    out = subprocess.run(['git', '-C', ROOT, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'],
                         capture_output=True, check=True).stdout.decode('utf-8')
    return [f for f in out.split('\0') if f and not EXCLUDE.match(f) and os.path.isfile(os.path.join(ROOT, f))]


def copy_to(target):
    for f in sources():
        dest = os.path.join(target, SLUG, f)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copy2(os.path.join(ROOT, f), dest)


def strip_blocks(path):
    with open(path, encoding='utf-8', newline='') as fh:
        lines = fh.readlines()
    out, skipping = [], False
    for line in lines:
        if '@selfhosted-start' in line:
            skipping = True
        if not skipping:
            out.append(line)
        if '@selfhosted-end' in line:
            skipping = False
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.writelines(out)


def zip_dir(base, name):
    zpath = os.path.join(DIST, name)
    if os.path.exists(zpath):
        os.remove(zpath)
    with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED) as z:
        for dirpath, _, files in os.walk(os.path.join(base, SLUG)):
            for f in sorted(files):
                full = os.path.join(dirpath, f)
                z.write(full, os.path.relpath(full, base).replace(os.sep, '/'))
    return zpath


os.makedirs(DIST, exist_ok=True)
work = tempfile.mkdtemp()
try:
    # 1. Self-hosted build: sources as they are
    copy_to(os.path.join(work, 'selfhosted'))
    print(zip_dir(os.path.join(work, 'selfhosted'), SLUG + '-selfhosted.zip'))

    # 2. WordPress.org build
    base = os.path.join(work, 'wporg')
    copy_to(base)
    w = os.path.join(base, SLUG)
    for f in ('includes/class-metzler-webshield-updater.php', 'includes/class-metzler-webshield-partner.php', 'partner.txt'):
        p = os.path.join(w, f)
        if os.path.exists(p):
            os.remove(p)
    main = os.path.join(w, SLUG + '.php')
    with open(main, encoding='utf-8', newline='') as fh:
        lines = [l for l in fh.readlines() if not l.startswith(' * Update URI:')]
    with open(main, 'w', encoding='utf-8', newline='') as fh:
        fh.writelines(lines)
    php_files = []
    for dirpath, _, files in os.walk(w):
        for f in files:
            if f.endswith('.php'):
                php_files.append(os.path.join(dirpath, f))
                strip_blocks(php_files[-1])
    strip_blocks(os.path.join(w, 'readme.txt'))

    leftovers = []
    for p in php_files:
        with open(p, encoding='utf-8', errors='replace') as fh:
            for n, line in enumerate(fh, 1):
                if GUARD_PHP.search(line):
                    leftovers.append(f'{os.path.relpath(p, w)}:{n}: {line.strip()}')
    with open(os.path.join(w, 'readme.txt'), encoding='utf-8') as fh:
        for n, line in enumerate(fh, 1):
            if GUARD_README.search(line):
                leftovers.append(f'readme.txt:{n}: {line.strip()}')
    if leftovers:
        print('WordPress.org build still contains self-hosted code:', *leftovers, sep='\n', file=sys.stderr)
        sys.exit(1)

    php = shutil.which('php')
    if not php:
        print('php not found: it is needed to check the syntax of the WordPress.org build.', file=sys.stderr)
        sys.exit(1)
    for p in php_files:
        r = subprocess.run([php, '-l', p], capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout, r.stderr, file=sys.stderr)
            sys.exit(1)

    print(zip_dir(base, SLUG + '-wporg.zip'))
    print('Done.')
finally:
    shutil.rmtree(work, ignore_errors=True)
