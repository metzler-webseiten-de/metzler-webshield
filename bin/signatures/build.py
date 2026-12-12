#!/usr/bin/env python3
"""
Converts YARA rules into the signature format of the Metzler Webshield file scanner.

    python bin/signatures/build.py

YARA is the source format: rules from open sources (see SOURCES) and own rules live as .yar files under
bin/signatures/sources/. WordPress sites cannot load the YARA library, so this script translates the part of
YARA that web shell rules use into a PHP array the plugin evaluates itself:

    strings   text (nocase, wide, fullword), hex with wildcards, jumps and alternatives, regular expressions
    condition and, or, not, parentheses, "N of them", "all/any of ($a*)", $a, $a at N, #a > N,
              filesize, uint8/16/32(N) == X, references to other rules of the same file

Rules using anything else (modules like pe or math, for/in loops, xor or base64 strings) are skipped and listed
in the report. Rules listed in disabled.txt are left out (false alarms found in the clean corpus test).

Output: includes/scanner/signatures/community-signatures.php
"""
import base64
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(ROOT, 'includes', 'scanner', 'signatures', 'community-signatures.php')

# Source key -> files (relative to sources/<key>/), license and where it comes from
SOURCES = {
    'signature-base': {
        'name': 'signature-base by Florian Roth (Nextron Systems)',
        'url': 'https://github.com/Neo23x0/signature-base',
        'license': 'Detection Rule License 1.1 (https://github.com/Neo23x0/signature-base/blob/master/LICENSE)',
        'files': ['thor-webshells.yar', 'gen_webshells.yar', 'gen_cn_webshells.yar', 'cn_pentestset_webshells.yar',
                  'apt_laudanum_webshells.yar', 'apt_webshell_chinachopper.yar', 'vul_php_zlib_backdoor.yar',
                  'webshell_regeorg.yar', 'gen_webshells_ext_vars.yar'],
    },
    'php-malware-finder': {
        'name': 'php-malware-finder by Julien Voisin and contributors',
        'url': 'https://github.com/jvoisin/php-malware-finder',
        'license': 'GNU LGPL v3 (https://www.gnu.org/licenses/lgpl-3.0.html)',
        'files': ['php.yar'],
    },
}

# Rules for other platforms never match PHP files, they only cost time
OTHER_PLATFORM = re.compile(r'(^|_)(asp|aspx|jsp|jspx|cfm|cfml|perl|pl|python|py|csharp|cs|dotnet|java|ps1|powershell|vbs|cgi|exe|elf)(_|$)', re.I)
# Generic rules describe what web shells usually do (input passed to a callback, encoded payloads) instead of a
# known shell. They are not applied to plugin files identical to their wordpress.org release, where legitimate
# code does the same things; the rules for known shells are.
GENERIC_FILES = {'gen_webshells.yar', 'gen_webshells_ext_vars.yar'}
NO_RULE_REFS = {'IsWhitelisted': ['false'], 'IsPhp': ['true']}


class Unsupported(Exception):
    pass


# --------------------------------------------------------------------------- parsing

def strip_comments(text):
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':  # string literal
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == '\\' else 1
            out.append(text[i:j + 1]); i = j + 1
        elif c == '/' and i + 1 < n and text[i + 1] == '/':
            while i < n and text[i] != '\n':
                i += 1
        elif c == '/' and i + 1 < n and text[i + 1] == '*':
            end = text.find('*/', i + 2)
            i = n if end == -1 else end + 2
        elif c == '/' and out and re.search(r'=\s*$', ''.join(out[-3:])):  # regex literal after "="
            j = i + 1
            while j < n and text[j] != '/':
                j += 2 if text[j] == '\\' else 1
            out.append(text[i:j + 1]); i = j + 1
        else:
            out.append(c); i += 1
    return ''.join(out)


def split_rules(text):
    """Yields (modifiers, name, body) for every rule, braces inside strings and regexes respected."""
    for m in re.finditer(r'((?:(?:private|global)\s+)*)rule\s+(\w+)(?:\s*:\s*[\w\s]+?)?\s*\{', text):
        i, depth, n = m.end(), 1, len(text)
        while i < n and depth:
            c = text[i]
            if c == '"':
                i += 1
                while i < n and text[i] != '"':
                    i += 2 if text[i] == '\\' else 1
            elif c == '/' and re.search(r'=\s*$', text[max(0, i - 5):i]):
                i += 1
                while i < n and text[i] != '/':
                    i += 2 if text[i] == '\\' else 1
            elif c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
            i += 1
        yield m.group(1).split(), m.group(2), text[m.end():i - 1]


def section(body, name, following):
    m = re.search(r'\b' + name + r'\s*:(.*?)(?=\b(?:' + '|'.join(following) + r')\s*:|\Z)', body, re.S)
    return m.group(1) if m else ''


def parse_meta(text):
    meta = {}
    for m in re.finditer(r'(\w+)\s*=\s*("(?:[^"\\]|\\.)*"|\S+)', text):
        v = m.group(2)
        meta.setdefault(m.group(1), v[1:-1] if v.startswith('"') else v)
    return meta


def unescape_text(s):
    out, i = bytearray(), 0
    while i < len(s):
        c = s[i]
        if c == '\\' and i + 1 < len(s):
            d = s[i + 1]
            if d == 'x':
                out.append(int(s[i + 2:i + 4], 16)); i += 4; continue
            out += {'n': b'\n', 't': b'\t', 'r': b'\r', '"': b'"', '\\': b'\\'}.get(d, ('\\' + d).encode()); i += 2; continue
        out += c.encode('utf-8'); i += 1
    return bytes(out)


def hex_to_regex(hexstr):
    """YARA hex string -> (PCRE source over bytes, longest fixed run as atom)."""
    tokens = re.findall(r'\[\s*\d*\s*-?\s*\d*\s*\]|\(|\)|\||[0-9A-Fa-f?]{2}', hexstr)
    parts, run, best = [], b'', b''
    for t in tokens:
        if t.startswith('['):
            m = re.match(r'\[\s*(\d*)\s*(-?)\s*(\d*)\s*\]', t)
            lo, dash, hi = m.group(1) or '0', m.group(2), m.group(3)
            parts.append('.{%s,%s}' % (lo, hi) if dash else '.{%s}' % lo)
            run = b''
        elif t in '()|':
            parts.append({'(': '(?:', ')': ')', '|': '|'}[t]); run = b''
        elif '?' in t:
            if t == '??':
                parts.append('.')
            elif t[0] == '?':
                parts.append('[' + ''.join('\\x%x%s' % (h, t[1]) for h in range(16)) + ']')
            else:
                parts.append('[\\x%s0-\\x%sf]' % (t[0], t[0]))
            run = b''
        else:
            parts.append('\\x' + t.lower()); run += bytes([int(t, 16)])
            if len(run) > len(best) and '(' not in parts:  # runs inside alternatives are not required
                best = run
    return ''.join(parts), best


def regex_atom(src):
    """Longest literal every match must contain (empty if none could be found safely)."""
    if re.search(r'(?<!\\)\|', src):
        return b''
    best, run, i, depth = b'', b'', 0, 0
    while i < len(src):
        c = src[i]
        lit = None
        if c == '\\' and i + 1 < len(src):
            d = src[i + 1]
            if d == 'x':
                lit = bytes([int(src[i + 2:i + 4], 16)]); step = 4
            elif not d.isalnum():
                lit = d.encode(); step = 2
            else:
                step = 2  # \s \d \w \b ...
        elif c in '([':
            # skip groups and classes, they may be optional or varying
            close = ')' if c == '(' else ']'
            lvl, j = 0, i
            while j < len(src):
                if src[j] == '\\':
                    j += 2; continue
                if src[j] == c and c == '(':
                    lvl += 1
                elif src[j] == close:
                    if c == '[' or lvl == 1:
                        break
                    lvl -= 1
                j += 1
            step = j - i + 1
        elif c in '.^$':
            step = 1
        elif c in '*+?{':
            step = 1
        else:
            lit = c.encode('utf-8'); step = 1
        nxt = src[i + step] if i + step < len(src) else ''
        optional = nxt in ('*', '?') or (nxt == '{' and re.match(r'\{0?,', src[i + step:]))
        if lit is not None and not optional:
            run += lit
            if len(run) > len(best):
                best = run
        else:
            if lit is not None and optional and run:
                pass
            run = b''
        i += step
    return best


def yara_regex_to_pcre(src):
    src = re.sub(r'\{,(\d+)\}', r'{0,\1}', src)  # YARA allows {,n}, older PCRE takes it literally
    return src


def parse_strings(text):
    strings, anon = [], 0
    pos = 0
    pat = re.compile(r'\$(\w*)\s*=\s*')
    while True:
        m = pat.search(text, pos)
        if not m:
            break
        name = m.group(1)
        if not name:
            anon += 1; name = '__anon%d' % anon
        i = m.end()
        c = text[i]
        if c == '"':
            j = i + 1
            while text[j] != '"':
                j += 2 if text[j] == '\\' else 1
            value, kind, end = text[i + 1:j], 'text', j + 1
        elif c == '{':
            j = text.index('}', i)
            value, kind, end = text[i + 1:j], 'hex', j + 1
        elif c == '/':
            j = i + 1
            while text[j] != '/':
                j += 2 if text[j] == '\\' else 1
            flags = re.match(r'[is]*', text[j + 1:]).group(0)
            value, kind, end = (text[i + 1:j], flags), 'regex', j + 1 + len(flags)
        else:
            raise Unsupported('string $%s' % name)
        mods_m = re.match(r'((?:\s+(?:nocase|ascii|wide|fullword|private|xor|base64|base64wide)(?:\([^)]*\))?)*)', text[end:])
        mods = set(re.findall(r'nocase|ascii|wide|fullword|private|xor|base64wide|base64', mods_m.group(1)))
        pos = end + len(mods_m.group(1))
        if mods & {'xor', 'base64', 'base64wide'}:
            raise Unsupported('modifier %s' % ','.join(sorted(mods & {'xor', 'base64', 'base64wide'})))
        strings.append(build_string(name, kind, value, mods))
    return strings


def build_string(name, kind, value, mods):
    # PHP files are ASCII or UTF-8, never UTF-16: "ascii wide" is searched as ascii, only wide-only strings
    # need the UTF-16 form
    if 'wide' in mods and 'ascii' in mods:
        mods = mods - {'wide'}
    nocase = 'nocase' in mods
    fullword = 'fullword' in mods
    wide_only = 'wide' in mods and 'ascii' not in mods
    if kind == 'text':
        raw = unescape_text(value)
        if wide_only:
            raw = b''.join(bytes([b, 0]) for b in raw)
        if fullword:
            src = '(?<![A-Za-z0-9_])(?:%s)(?![A-Za-z0-9_])' % bytes_to_regex(raw)
            return {'n': name, 't': 're', 'v': src, 'i': nocase, 'a': raw.lower()}
        return {'n': name, 't': 'lit', 'v': raw, 'i': nocase, 'a': raw.lower()}
    if kind == 'hex':
        src, atom = hex_to_regex(value)
        return {'n': name, 't': 're', 'v': src, 'i': False, 's': True, 'a': atom.lower()}
    src, flags = value
    if wide_only:
        raise Unsupported('wide regex')
    src = yara_regex_to_pcre(src)
    if fullword:
        src = '(?<![A-Za-z0-9_])(?:%s)(?![A-Za-z0-9_])' % src
    return {'n': name, 't': 're', 'v': src, 'i': nocase or 'i' in flags, 's': 's' in flags, 'a': regex_atom(value[0]).lower()}


def bytes_to_regex(b):
    return ''.join(('\\/' if x == 47 else re.escape(chr(x))) if 32 <= x < 127 else '\\x%02x' % x for x in b)


# --------------------------------------------------------------------------- conditions

TOKEN = re.compile(r'\s*(?:(?P<num>0x[0-9a-fA-F]+|\d+(?:KB|MB)?)|(?P<var>[$#@!]\w*\*?)|(?P<op>==|!=|<=|>=|<|>|\(|\)|,|\.\.|-)|(?P<id>[A-Za-z_][\w.]*))')


def tokenize(text):
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise Unsupported('condition near "%s"' % text[pos:pos + 20])
        for k in ('num', 'var', 'op', 'id'):
            if m.group(k) is not None:
                out.append((k, m.group(k)))
        pos = m.end()
    return out


def number(tok):
    v = tok[1]
    if v.endswith('KB'):
        return int(v[:-2]) * 1024
    if v.endswith('MB'):
        return int(v[:-2]) * 1024 * 1024
    return int(v, 16) if v.startswith('0x') else int(v)


class CondParser:
    def __init__(self, tokens, names, rule_names):
        self.t, self.i, self.names, self.rule_names = tokens, 0, names, rule_names

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else (None, None)

    def take(self, value=None):
        tok = self.peek()
        if value is not None and tok[1] != value:
            raise Unsupported('expected %s got %s' % (value, tok[1]))
        self.i += 1
        return tok

    def parse(self):
        node = self.expr()
        if self.i != len(self.t):
            raise Unsupported('trailing %s' % (self.peek(),))
        return node

    def expr(self):
        node = self.and_expr()
        while self.peek()[1] == 'or':
            self.take(); node = ['or', node, self.and_expr()]
        return node

    def and_expr(self):
        node = self.not_expr()
        while self.peek()[1] == 'and':
            self.take(); node = ['and', node, self.not_expr()]
        return node

    def not_expr(self):
        if self.peek()[1] == 'not':
            self.take(); return ['not', self.not_expr()]
        return self.primary()

    def set_of(self):
        if self.peek()[1] == 'them':
            self.take(); return list(range(len(self.names)))
        self.take('(')
        idx = []
        while True:
            k, v = self.take()
            if k != 'var' or v[0] != '$':
                raise Unsupported('set item %s' % v)
            if v.endswith('*'):
                prefix = v[1:-1]
                idx += [i for i, n in enumerate(self.names) if n.startswith(prefix)]
            else:
                idx.append(self.names.index(v[1:]))
            if self.peek()[1] == ',':
                self.take(); continue
            self.take(')'); break
        return idx

    def bound(self):
        """N, filesize or filesize - N, as [from_end, offset]."""
        k, v = self.take()
        if k == 'num':
            return [False, number((k, v))]
        if v == 'filesize':
            if self.peek()[1] == '-':
                self.take(); kk, vv = self.take()
                if kk != 'num':
                    raise Unsupported('range bound')
                return [True, -number((kk, vv))]
            return [True, 0]
        raise Unsupported('range bound %s' % v)

    def compare(self):
        op = self.take()[1]
        if op not in ('==', '!=', '<', '<=', '>', '>='):
            raise Unsupported('operator %s' % op)
        k, v = self.take()
        if k != 'num':
            raise Unsupported('compare with %s' % v)
        return op, number((k, v))

    def primary(self):
        k, v = self.peek()
        if v == '(':
            self.take(); node = self.expr(); self.take(')'); return node
        if k == 'num' or v in ('all', 'any', 'none'):
            self.take()
            if self.peek()[1] != 'of':
                raise Unsupported('number without of')
            self.take('of')
            idx = self.set_of()
            quant = 'all' if v == 'all' else ('any' if v == 'any' else (0 if v == 'none' else number((k, v))))
            if v == 'none':
                return ['not', ['of', 1, idx]]
            return ['of', quant, idx]
        if k == 'var':
            self.take()
            name = v[1:]
            if v[0] == '$':
                if name not in self.names:
                    raise Unsupported('unknown string %s' % v)
                idx = self.names.index(name)
                if self.peek()[1] == 'at':
                    self.take(); kk, vv = self.take()
                    if kk != 'num':
                        raise Unsupported('at expression')
                    return ['at', idx, number((kk, vv))]
                if self.peek()[1] == 'in':
                    self.take(); self.take('(')
                    lo = self.bound(); self.take('..'); hi = self.bound(); self.take(')')
                    return ['in', idx, lo, hi]
                return ['str', idx]
            if v[0] == '#':
                if name not in self.names:
                    raise Unsupported('unknown count %s' % v)
                op, n = self.compare()
                return ['count', self.names.index(name), op, n]
            raise Unsupported('%s operator' % v[0])
        if v == 'filesize':
            self.take(); op, n = self.compare(); return ['filesize', op, n]
        m = re.match(r'u?int(8|16|32)(be)?$', v or '')
        if m:
            self.take(); self.take('(')
            kk, vv = self.take()
            if kk != 'num':
                raise Unsupported('int offset')
            self.take(')')
            op, n = self.compare()
            return ['uint', int(m.group(1)), number((kk, vv)), op, n, bool(m.group(2))]
        if v in ('true', 'false'):
            self.take(); return [v]
        if k == 'id':
            self.take()
            if v in NO_RULE_REFS:
                return NO_RULE_REFS[v]
            if v in self.rule_names:
                return ['rule', v]
            raise Unsupported('identifier %s' % v)
        raise Unsupported('token %s' % v)


def needs_a_string(node):
    """False if the condition could be true without any string matching (then the prefilter must not skip it)."""
    def ev(n):
        op = n[0]
        if op == 'and':
            return ev(n[1]) and ev(n[2])
        if op == 'or':
            return ev(n[1]) or ev(n[2])
        if op == 'not':
            return True  # conservative: "not $a" holds without matches
        if op in ('str', 'at', 'in'):
            return False
        if op == 'count':
            return n[2] in ('==', '<=', '<', '!=') and True or False
        if op == 'of':
            return n[1] == 0
        if op in ('filesize', 'uint', 'true'):
            return True
        if op == 'false':
            return False
        if op == 'rule':
            return True  # resolved at runtime, keep it simple
        return True
    return not ev(node)


# --------------------------------------------------------------------------- output

def php_str(b):
    if isinstance(b, str):
        b = b.encode('utf-8')
    out = ['"']
    for x in b:
        ch = chr(x)
        if ch in '\\"$':
            out.append('\\' + ch)
        elif 32 <= x < 127:
            out.append(ch)
        else:
            out.append('\\x%02x' % x)
    out.append('"')
    return ''.join(out)


def php_value(v, indent=0):
    pad = '    ' * indent
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if v is None:
        return 'null'
    if isinstance(v, int):
        return str(v)
    if isinstance(v, (bytes, str)):
        return php_str(v)
    if isinstance(v, list):
        if all(isinstance(x, (int, str, bool)) for x in v) and len(v) < 12:
            return 'array(' + ', '.join(php_value(x) for x in v) + ')'
        return 'array(\n' + ''.join(pad + '    ' + php_value(x, indent + 1) + ',\n' for x in v) + pad + ')'
    if isinstance(v, dict):
        return 'array(\n' + ''.join(pad + '    ' + php_str(k) + ' => ' + php_value(x, indent + 1) + ',\n' for k, x in v.items()) + pad + ')'
    raise TypeError(type(v))


# The signature file holds the markers of known web shells. Stored as plain text, virus scanners on servers
# (ImunifyAV, ClamAV, maldet) and desktops flag the plugin itself as malware and quarantine it. So the file is
# XOR-masked and base64 encoded, the plugin decodes it in memory. KEY must match Metzler_Webshield_Signatures::KEY.
KEY = b'mws-signatures-v1'


def write_encoded(payload):
    masked = bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(payload))
    blob = base64.b64encode(masked).decode('ascii')
    lines = '\n'.join(blob[i:i + 120] for i in range(0, len(blob), 120))
    body = ("<?php\n// Generated by bin/signatures/build.py from YARA rules, do not edit. Sources and licenses: LICENSES.md\n"
            "// Encoded so that virus scanners do not mistake the signatures for the malware they describe.\n"
            "if ( ! defined( 'ABSPATH' ) ) exit;\n\nreturn '" + lines + "';\n")
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w', encoding='ascii', newline='\n') as f:
        f.write(body)


def atom_chunks(rules):
    """Prefilter: unique atoms, longest first, split into regex sized chunks; plus which atoms are prefixes of
    which, because at one position only the longest atom is reported."""
    atoms = sorted({st['a'] for r in rules for st in r['strings'] if st['a']}, key=lambda a: (-len(a), a))
    index = {a: i for i, a in enumerate(atoms)}
    prefixes = {}
    for a in atoms:
        p = [index[b] for b in atoms if b != a and len(b) < len(a) and a.startswith(b)]
        if p:
            prefixes[str(index[a])] = p
    chunks, cur, size = [], [], 0
    for i, a in enumerate(atoms):
        if cur and (len(cur) >= 400 or size + len(a) * 4 > 40000):
            chunks.append(cur); cur, size = [], 0
        cur.append(i); size += len(a) * 4 + 1
    if cur:
        chunks.append(cur)
    return {'atoms': [base64.b64encode(a).decode('ascii') for a in atoms], 'chunks': chunks, 'prefixes': prefixes}


def main():
    disabled = {}
    dis_file = os.path.join(HERE, 'disabled.txt')
    if os.path.exists(dis_file):
        for line in open(dis_file, encoding='utf-8'):
            line = line.split('#', 1)[0].strip()
            if line:
                disabled[line] = True

    rules, skipped, report = [], [], {}
    for key, src in SOURCES.items():
        report[key] = {'total': 0, 'converted': 0, 'other_platform': 0, 'unsupported': 0, 'disabled': 0}
        for fname in src['files']:
            path = os.path.join(HERE, 'sources', key, fname)
            text = strip_comments(open(path, encoding='utf-8', errors='replace').read())
            parsed = list(split_rules(text))
            rule_names = {n for _, n, _ in parsed}
            for mods, name, body in parsed:
                rid = key + ':' + name
                report[key]['total'] += 1
                meta = parse_meta(section(body, 'meta', ['strings', 'condition']))
                if OTHER_PLATFORM.search(name) or re.search(r'\b(asp|aspx|jsp|perl|python|c#|\.net)\b', meta.get('description', ''), re.I) and not re.search(r'\bphp\b', meta.get('description', ''), re.I):
                    report[key]['other_platform'] += 1
                    continue
                if rid in disabled:
                    report[key]['disabled'] += 1
                    continue
                try:
                    strings = parse_strings(section(body, 'strings', ['condition']))
                    names = [s['n'] for s in strings]
                    cond = CondParser(tokenize(section(body, 'condition', ['__none__'])), names, rule_names).parse()
                except (Unsupported, ValueError, IndexError) as e:
                    report[key]['unsupported'] += 1
                    skipped.append('%s: %s' % (rid, e))
                    continue
                for s in strings:
                    s['n'] = s['n'][:40]
                    if len(s.get('a', b'')) < 4:
                        s['a'] = b''
                rule = {
                    'id': rid,
                    'name': name,
                    'src': key,
                    'private': 'private' in mods,
                    'global': 'global' in mods,
                    'generic': fname in GENERIC_FILES,
                    'author': meta.get('author', ''),
                    'desc': meta.get('description', ''),
                    'ref': meta.get('reference', ''),
                    'strings': [{k: v for k, v in s.items() if k != 'n'} for s in strings],
                    'cond': cond,
                }
                # A rule can be skipped when no atom occurs only if every string has an atom
                rule['prefilter'] = needs_a_string(cond) and all(len(s['a']) >= 4 for s in strings)
                rules.append(rule)
                report[key]['converted'] += 1

    # Rule references point into the same source; keep ids unique per source
    for r in rules:
        def fix(n):
            if n[0] == 'rule':
                return ['rule', r['src'] + ':' + n[1]]
            return [fix(x) if isinstance(x, list) and x and isinstance(x[0], str) else x for x in n]
        r['cond'] = fix(r['cond'])
    ids = {r['id'] for r in rules}
    def refs(n):
        if n[0] == 'rule':
            yield n[1]
        for x in n[1:]:
            if isinstance(x, list) and x and isinstance(x[0], str):
                yield from refs(x)
    rules = [r for r in rules if all(x in ids for x in refs(r['cond']))]

    sources = {k: {'name': v['name'], 'url': v['url'], 'license': v['license']} for k, v in SOURCES.items()}
    chunks = atom_chunks(rules)
    # Byte strings travel as base64 inside the JSON
    for r in rules:
        for st in r['strings']:
            for f in ('v', 'a'):
                st[f] = base64.b64encode(st[f] if isinstance(st[f], bytes) else st[f].encode('utf-8')).decode('ascii')
    payload = json.dumps({'sources': sources, 'rules': rules, 'chunks': chunks}, separators=(',', ':')).encode('utf-8')
    write_encoded(payload)

    print(json.dumps(report, indent=2))
    print('rules written:', len(rules), ' private:', sum(r['private'] for r in rules), ' without prefilter:', sum(not r['prefilter'] and not r['private'] for r in rules))
    with open(os.path.join(HERE, 'skipped.txt'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(skipped) + '\n')
    print('skipped (unsupported):', len(skipped), '-> bin/signatures/skipped.txt')


if __name__ == '__main__':
    main()
