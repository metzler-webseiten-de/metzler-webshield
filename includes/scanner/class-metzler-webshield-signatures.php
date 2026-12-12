<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Community malware signatures: YARA rules from open sources (signature-base, php-malware-finder), converted
 * by bin/signatures/build.py. Sources, authors and licenses: signatures/LICENSES.md.
 *
 * The plugin cannot load the YARA library, so this class evaluates the converted rules itself. A prefilter keeps
 * it fast: every string has a literal ("atom") that each match contains, a plain substring search finds which
 * atoms occur in a file (measured five times faster than one big regex), and only rules with an occurring atom
 * are evaluated.
 */
class Metzler_Webshield_Signatures {

    /** Must match KEY in bin/signatures/build.py. */
    const KEY = 'mws-signatures-v1';
    const FILE = __DIR__ . '/signatures/community-signatures.php';

    /** @var array|null */
    private static $db = null;

    // Per file state
    private $content = '';
    private $lower = '';
    private $size = 0;
    private $string_memo = array();
    private $rule_memo = array();

    /**
     * The first rule (by order of the sources) that matches the content, or null.
     *
     * @param string   $content   File content (may be cut for huge files).
     * @param int      $size      Real file size.
     * @param bool     $specific_only Only rules for known malware, no generic ones (for files identical to
     *                                their wordpress.org release, where legitimate code looks generic).
     * @param string[] $skip_srcs Sources not to use for this file.
     * @return array|null {id, name, author, description, source, source_name, license}
     */
    public static function match( string $content, int $size, bool $specific_only = false, array $skip_srcs = array() ): ?array {
        $db = self::db();
        if ( ! $db ) return null;
        $engine = new self( $content, $size );
        return $engine->run( $db, $skip_srcs, $specific_only );
    }

    /**
     * Number of rules, for the scan report and tests.
     */
    public static function count(): int {
        $db = self::db();
        if ( ! $db ) return 0;
        return count( array_filter( $db['rules'], function ( $r ) { return empty( $r['private'] ); } ) );
    }

    /**
     * Decodes the signature file once per request.
     */
    public static function db(): array {
        if ( null !== self::$db ) return self::$db;
        self::$db = array();
        if ( ! is_readable( self::FILE ) ) return self::$db;

        // Line breaks may be CRLF after a checkout or an FTP upload in ASCII mode
        $blob = base64_decode( (string) preg_replace( '/\s+/', '', (string) include self::FILE ), true );
        if ( false === $blob ) return self::$db;
        $key = self::KEY;
        $klen = strlen( $key );
        $plain = $blob ^ str_repeat( $key, (int) ceil( strlen( $blob ) / $klen ) );
        $data = json_decode( substr( $plain, 0, strlen( $blob ) ), true );
        if ( ! is_array( $data ) || empty( $data['rules'] ) ) return self::$db;

        $by_id = array();
        foreach ( $data['rules'] as $i => &$rule ) {
            foreach ( $rule['strings'] as &$string ) {
                $string['v'] = base64_decode( $string['v'] );
                $string['a'] = base64_decode( $string['a'] );
                if ( 're' === $string['t'] ) {
                    $string['p'] = '/' . $string['v'] . '/' . ( ! empty( $string['i'] ) ? 'i' : '' ) . ( ! empty( $string['s'] ) ? 's' : '' );
                }
            }
            unset( $string );
            $by_id[ $rule['id'] ] = $i;
        }
        unset( $rule );

        // Atom index -> rules that contain it
        $atoms = array_map( 'base64_decode', $data['chunks']['atoms'] );
        $atom_index = array_flip( $atoms );
        $atom_rules = array();
        $always = array();
        foreach ( $data['rules'] as $i => $rule ) {
            if ( empty( $rule['prefilter'] ) ) {
                $always[] = $i;
                continue;
            }
            foreach ( $rule['strings'] as $string ) {
                if ( '' !== $string['a'] && isset( $atom_index[ $string['a'] ] ) ) {
                    $atom_rules[ $atom_index[ $string['a'] ] ][ $i ] = true;
                }
            }
        }
        self::$db = array(
            'sources'    => $data['sources'],
            'rules'      => $data['rules'],
            'by_id'      => $by_id,
            'atoms'      => $atoms,
            'atom_index' => $atom_index,
            'atom_rules' => $atom_rules,
            'always'     => $always,
        );
        return self::$db;
    }

    private function __construct( string $content, int $size ) {
        $this->content = $content;
        $this->lower = strtolower( $content );
        $this->size = $size;
    }

    private function run( array $db, array $skip_srcs, bool $specific_only ): ?array {
        // Which atoms occur
        $found = array();
        foreach ( $db['atoms'] as $index => $atom ) {
            if ( false !== strpos( $this->lower, $atom ) ) {
                $found[ $index ] = true;
            }
        }

        $candidates = array_fill_keys( $db['always'], true );
        foreach ( array_keys( $found ) as $atom ) {
            foreach ( $db['atom_rules'][ $atom ] ?? array() as $rule => $unused ) {
                $candidates[ $rule ] = true;
            }
        }
        ksort( $candidates );

        $global_ok = array();
        foreach ( array_keys( $candidates ) as $i ) {
            $rule = $db['rules'][ $i ];
            if ( ! empty( $rule['private'] ) || in_array( $rule['src'], $skip_srcs, true ) ) continue;
            if ( $specific_only && ! empty( $rule['generic'] ) ) continue;
            if ( ! isset( $global_ok[ $rule['src'] ] ) ) {
                $global_ok[ $rule['src'] ] = $this->globals_hold( $db, $rule['src'] );
            }
            if ( ! $global_ok[ $rule['src'] ] ) continue;
            if ( $this->rule_matches( $db, $i ) ) {
                $source = $db['sources'][ $rule['src'] ] ?? array();
                return array(
                    'id'          => $rule['id'],
                    'name'        => $rule['name'],
                    'author'      => $rule['author'],
                    'description' => $rule['desc'],
                    'source'      => $rule['src'],
                    'source_name' => $source['name'] ?? $rule['src'],
                    'license'     => $source['license'] ?? '',
                );
            }
        }
        return null;
    }

    /** YARA "global" rules have to hold for every other rule of their file. */
    private function globals_hold( array $db, string $src ): bool {
        foreach ( $db['rules'] as $i => $rule ) {
            if ( ! empty( $rule['global'] ) && $rule['src'] === $src && ! $this->rule_matches( $db, $i ) ) {
                return false;
            }
        }
        return true;
    }

    private function rule_matches( array $db, int $i ): bool {
        if ( ! isset( $this->rule_memo[ $i ] ) ) {
            $this->rule_memo[ $i ] = false; // guards against reference loops
            $this->rule_memo[ $i ] = $this->cond( $db, $i, $db['rules'][ $i ]['cond'] );
        }
        return $this->rule_memo[ $i ];
    }

    private function cond( array $db, int $rule, array $node ): bool {
        switch ( $node[0] ) {
            case 'and':
                return $this->cond( $db, $rule, $node[1] ) && $this->cond( $db, $rule, $node[2] );
            case 'or':
                return $this->cond( $db, $rule, $node[1] ) || $this->cond( $db, $rule, $node[2] );
            case 'not':
                return ! $this->cond( $db, $rule, $node[1] );
            case 'true':
                return true;
            case 'false':
                return false;
            case 'str':
                return $this->string_found( $db, $rule, $node[1] );
            case 'of':
                $need = 'all' === $node[1] ? count( $node[2] ) : ( 'any' === $node[1] ? 1 : (int) $node[1] );
                if ( $need <= 0 ) return true;
                $hits = 0;
                $left = count( $node[2] );
                foreach ( $node[2] as $index ) {
                    $left--;
                    if ( $this->string_found( $db, $rule, $index ) && ++$hits >= $need ) return true;
                    if ( $hits + $left < $need ) return false;
                }
                return false;
            case 'count':
                return self::compare( $this->string_count( $db, $rule, $node[1] ), $node[2], (int) $node[3] );
            case 'at':
                return $this->string_at( $db['rules'][ $rule ]['strings'][ $node[1] ], (int) $node[2] );
            case 'in':
                return $this->string_in( $db, $rule, $node[1], $this->bound( $node[2] ), $this->bound( $node[3] ) );
            case 'filesize':
                return self::compare( $this->size, $node[1], (int) $node[2] );
            case 'uint':
                return self::compare( $this->read_int( (int) $node[1], (int) $node[2], ! empty( $node[5] ) ), $node[3], (int) $node[4] );
            case 'rule':
                return isset( $db['by_id'][ $node[1] ] ) && $this->rule_matches( $db, $db['by_id'][ $node[1] ] );
        }
        return false;
    }

    private static function compare( int $a, string $op, int $b ): bool {
        switch ( $op ) {
            case '==': return $a === $b;
            case '!=': return $a !== $b;
            case '<':  return $a < $b;
            case '<=': return $a <= $b;
            case '>':  return $a > $b;
            case '>=': return $a >= $b;
        }
        return false;
    }

    private function bound( array $bound ): int {
        return $bound[0] ? strlen( $this->content ) + (int) $bound[1] : (int) $bound[1];
    }

    private function string_found( array $db, int $rule, int $index ): bool {
        $key = $rule . ':' . $index;
        if ( ! isset( $this->string_memo[ $key ] ) ) {
            $string = $db['rules'][ $rule ]['strings'][ $index ];
            // Atom missing: the string cannot match
            if ( '' !== $string['a'] && false === strpos( $this->lower, $string['a'] ) ) {
                $this->string_memo[ $key ] = false;
            } elseif ( 'lit' === $string['t'] ) {
                $this->string_memo[ $key ] = false !== ( empty( $string['i'] ) ? strpos( $this->content, $string['v'] ) : stripos( $this->content, $string['v'] ) );
            } else {
                $this->string_memo[ $key ] = 1 === @preg_match( $string['p'], $this->content ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a broken pattern counts as no match
            }
        }
        return $this->string_memo[ $key ];
    }

    private function string_count( array $db, int $rule, int $index ): int {
        if ( ! $this->string_found( $db, $rule, $index ) ) return 0;
        $string = $db['rules'][ $rule ]['strings'][ $index ];
        if ( 'lit' === $string['t'] ) {
            return empty( $string['i'] ) ? substr_count( $this->content, $string['v'] ) : substr_count( $this->lower, strtolower( $string['v'] ) );
        }
        return (int) @preg_match_all( $string['p'], $this->content ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
    }

    private function string_at( array $string, int $offset ): bool {
        if ( 'lit' === $string['t'] ) {
            $part = substr( $this->content, $offset, strlen( $string['v'] ) );
            return empty( $string['i'] ) ? $part === $string['v'] : 0 === strcasecmp( $part, $string['v'] );
        }
        return 1 === @preg_match( '/\G(?:' . $string['v'] . ')/' . ( ! empty( $string['i'] ) ? 'i' : '' ) . ( ! empty( $string['s'] ) ? 's' : '' ), $this->content, $m, 0, $offset ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
    }

    private function string_in( array $db, int $rule, int $index, int $from, int $to ): bool {
        if ( ! $this->string_found( $db, $rule, $index ) ) return false;
        $from = max( 0, $from );
        if ( $from > strlen( $this->content ) ) return false;
        $string = $db['rules'][ $rule ]['strings'][ $index ];
        if ( 'lit' === $string['t'] ) {
            $pos = empty( $string['i'] ) ? strpos( $this->content, $string['v'], $from ) : stripos( $this->content, $string['v'], $from );
            return false !== $pos && $pos <= $to;
        }
        if ( 1 !== @preg_match( $string['p'], $this->content, $m, PREG_OFFSET_CAPTURE, $from ) ) return false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        return $m[0][1] <= $to;
    }

    private function read_int( int $bits, int $offset, bool $big_endian ): int {
        $bytes = substr( $this->content, $offset, $bits / 8 );
        if ( strlen( $bytes ) < $bits / 8 ) return -1;
        $format = 8 === $bits ? 'C' : ( 16 === $bits ? ( $big_endian ? 'n' : 'v' ) : ( $big_endian ? 'N' : 'V' ) );
        return (int) unpack( $format, $bytes )[1];
    }
}
