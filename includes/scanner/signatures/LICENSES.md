# Community malware signatures

`community-signatures.php` holds malware signatures converted from open YARA rule sets by
`bin/signatures/build.py` (in the source repository). The file is encoded so that virus scanners do not
mistake the signatures for the malware they describe; the plugin decodes it in memory.

Every finding made with these rules names the rule, its author and the rule set it comes from.

## signature-base

- Author: Florian Roth (Nextron Systems) and the authors named in each rule (for example Arnim Rupp for the
  generic web shell rules)
- Source: https://github.com/Neo23x0/signature-base (directory `yara/`, web shell rule files)
- Version: commit a64d7083c60480dac8771b5b8ed3f156c193d93c (2026-12-10)
- License: Detection Rule License (DRL) 1.1, https://github.com/Neo23x0/signature-base/blob/master/LICENSE

## php-malware-finder

- Author: Julien Voisin and contributors (originally NBS System)
- Source: https://github.com/jvoisin/php-malware-finder (`data/php.yar`)
- Version: commit 87b6d7faa4829b1e1c7c8895ef33d2b84d00b11f (2023-05-06)
- License: GNU Lesser General Public License v3, see `LICENSE-LGPL-3.0.txt` and `LICENSE-GPL-3.0.txt`

## Changes made in the conversion

- Rules for other platforms (ASP, ASPX, JSP, Perl, Python, .NET and others) are left out, the scanner only
  applies these signatures to PHP files.
- UTF-16 ("wide") variants of strings are left out, PHP files are never UTF-16.
- Rules using YARA features the converter does not support are left out (listed in `bin/signatures/skipped.txt`).
- Rules that raised false alarms on clean WordPress plugins are left out (listed with the reason in
  `bin/signatures/disabled.txt`).
- php-malware-finder's hash allowlists are not used; the plugin skips WordPress.org originals by their official
  checksums instead.
