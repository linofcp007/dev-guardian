<?php
/**
 * Declares, empty, every class, interface and trait a project's PHP names and
 * nobody defines — for Psalm's taint analysis (mcp/src/runners/psalmRun.ts).
 *
 * Psalm stops where it meets a class it does not know: it never reads a class
 * whose parent, interface or trait is missing (6 says nothing about it), and 7
 * also stops at a parameter typed with one and after its first use. dev-guardian
 * leaves `vendor/` out and WordPress is never in the project, so every widget,
 * REST controller, Laravel or Symfony controller was a class with no findings.
 * An empty declaration is enough for the analysis to go on (measured on Psalm
 * 6.21.5 and 7.46.0, 2026-12-24: test/e2e/psalmSast.test.ts); a call into it
 * still ends a flow, as a call into code Psalm cannot see always did.
 *
 * Reads files and writes one: nothing of the project is included or run. PHP's
 * own tokenizer reads them, so a file with a syntax error is read too.
 *
 *   php declare-missing.php <psalm.phar or launcher> <list.json> <out.phpstub>
 *
 * `list.json` is a JSON array of absolute paths. Prints one JSON object:
 * `declared`, how many declarations were written; `issues`, the issue types of
 * that Psalm that are neither about taint nor about code it left unread (its
 * `UnanalyzedCode`). Exit 1, a line on stderr: Psalm's own
 * stubs were not found — without them a class Psalm knows (PDO, with its sinks)
 * would be declared empty over its own definition.
 */

declare(strict_types=1);

ini_set('memory_limit', '-1');

/** Names that are types or keywords, never a class one can declare (`Resource` and `Enum` are). */
const RESERVED = [
    'abstract', 'and', 'array', 'as', 'bool', 'break', 'callable', 'case', 'catch', 'class', 'clone', 'const', 'continue', 'declare',
    'default', 'die', 'do', 'echo', 'else', 'elseif', 'empty', 'enddeclare', 'endfor', 'endforeach', 'endif', 'endswitch', 'endwhile',
    'eval', 'exit', 'extends', 'false', 'final', 'finally', 'float', 'fn', 'for', 'foreach', 'function', 'global', 'goto', 'if',
    'implements', 'include', 'include_once', 'instanceof', 'insteadof', 'int', 'interface', 'isset', 'iterable', 'list', 'match', 'mixed',
    'namespace', 'never', 'new', 'null', 'object', 'or', 'parent', 'print', 'private', 'protected', 'public', 'readonly', 'require',
    'require_once', 'return', 'self', 'static', 'string', 'switch', 'throw', 'trait', 'true', 'try', 'unset', 'use', 'var', 'void',
    'while', 'xor', 'yield', '__halt_compiler', '__class__', '__dir__', '__file__', '__function__', '__line__', '__method__',
    '__namespace__', '__trait__', '__property__',
];
/** What a docblock writes, in lower case, for a type that is no class. */
const DOCBLOCK_TYPES = ['boolean', 'double', 'integer', 'number', 'numeric', 'resource', 'scalar'];

/** What a declaration is, the strongest use winning: a name in `use` inside a class is a trait whatever else it is. */
const KINDS = ['class' => 0, 'exception' => 1, 'interface' => 2, 'trait' => 3];

final class Names
{
    /** @var array<string, true> lower-case names some file declares */
    public array $declared = [];
    /** @var array<string, array{name: string, kind: string}> by lower-case name */
    public array $used = [];

    private string $namespace = '';
    /** @var array<string, string> alias in lower case => full name */
    private array $imports = [];

    public function read(string $code, bool $declarationsOnly = false): void
    {
        $this->namespace = '';
        $this->imports = [];
        $tokens = [];
        foreach (PhpToken::tokenize($code) as $token) {
            if (!$token->is([T_WHITESPACE, T_COMMENT, T_OPEN_TAG, T_INLINE_HTML])) {
                $tokens[] = $token;
            }
        }
        $count = count($tokens);
        /** What each open `{` is: 'class', 'namespace' or 'block'. */
        $blocks = [];
        $parens = 0;
        /** The parenthesis depth a class or namespace body's `{` is expected at, and which it is. */
        $pending = null;
        /** The kind of name the list being read holds: after `extends`, `implements`, a trait `use`, `catch (`. */
        $list = null;
        $inInterface = false;
        for ($i = 0; $i < $count; $i++) {
            $token = $tokens[$i];
            $previous = $tokens[$i - 1] ?? null;
            $next = $tokens[$i + 1] ?? null;
            if ($token->is(T_DOC_COMMENT)) {
                if (!$declarationsOnly) {
                    $this->readDocblock($token->text);
                }
                // Not a neighbour of anything: drop it, so `new /** x */ Foo` reads as `new Foo`.
                array_splice($tokens, $i, 1);
                $count--;
                $i--;
                continue;
            }
            if ($token->is(['(', '[', T_ATTRIBUTE])) {
                $parens++;
                continue;
            }
            if ($token->is([')', ']'])) {
                $parens = max(0, $parens - 1);
                if ($list === 'exception') {
                    $list = null;
                }
                continue;
            }
            if ($token->is(['{', T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES])) {
                if ($pending !== null && $pending[1] === $parens && $token->is('{')) {
                    $blocks[] = $pending[0];
                    $pending = null;
                } else {
                    $blocks[] = 'block';
                }
                $list = null;
                continue;
            }
            if ($token->is('}')) {
                array_pop($blocks);
                continue;
            }
            if ($token->is(';')) {
                $list = null;
                continue;
            }
            if ($token->is(T_NAMESPACE)) {
                $named = $next !== null && $next->is([T_STRING, T_NAME_QUALIFIED]);
                $this->namespace = $named ? $next->text : '';
                $this->imports = [];
                if ($named) {
                    $i++;
                }
                if (($tokens[$i + 1] ?? null)?->is('{')) {
                    $pending = ['namespace', $parens];
                }
                continue;
            }
            if ($token->is(T_USE)) {
                $inside = end($blocks);
                if ($inside === 'class') {
                    $list = 'trait';
                } elseif ($previous === null || !$previous->is(')')) {
                    $i = $this->readImport($tokens, $i + 1);
                }
                continue;
            }
            $classLike = $token->is([T_CLASS, T_INTERFACE, T_TRAIT, T_ENUM]);
            if ($classLike && $previous !== null && $previous->is([T_DOUBLE_COLON, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_FUNCTION, T_CONST])) {
                continue;
            }
            if ($classLike) {
                $pending = ['class', $parens];
                $inInterface = $token->is(T_INTERFACE);
                // An anonymous class has no name: `(`, `extends`, `{` or an attribute's `]` before it follows.
                if ($next !== null && $next->is(T_STRING)) {
                    $this->declared[strtolower($this->inNamespace($next->text))] = true;
                    $i++;
                }
                continue;
            }
            if ($token->is(T_EXTENDS)) {
                $list = $inInterface ? 'interface' : 'class';
                continue;
            }
            if ($token->is(T_IMPLEMENTS)) {
                $list = 'interface';
                continue;
            }
            if ($token->is(T_CATCH)) {
                $list = 'exception';
                continue;
            }
            if (!$token->is([T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED, T_NAME_RELATIVE])) {
                continue;
            }
            if ($token->is(T_STRING) && strtolower($token->text) === 'class_alias' && $next !== null && $next->is('(')) {
                $this->readAlias($tokens, $i + 2);
                continue;
            }
            if ($declarationsOnly || $token->is(T_STRING) && $previous !== null && $previous->is([
                T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_CONST, T_GOTO, T_AS, T_INSTEADOF,
            ])) {
                continue;
            }
            $isNew = $previous !== null && $previous->is(T_NEW);
            // A function call — or an attribute with arguments, which nothing here needs — or an enum's case.
            if ($next !== null && $next->is('(') && !$isNew || $previous?->is(T_CASE) && !$next?->is(T_DOUBLE_COLON)) {
                continue;
            }
            $kind = $list ?? ($isNew && ($tokens[$i - 2] ?? null)?->is(T_THROW) ? 'exception' : 'class');
            $this->use($this->resolve($token->text), $kind);
        }
    }

    /** `use A\B, C as D;` and `use A\{B, C as D};` from the token after `use`; the index of its `;`. */
    private function readImport(array $tokens, int $i): int
    {
        $function = ($tokens[$i] ?? null)?->is([T_FUNCTION, T_CONST]) ?? false;
        $prefix = '';
        $name = '';
        $alias = '';
        for (; isset($tokens[$i]) && !$tokens[$i]->is(';'); $i++) {
            $token = $tokens[$i];
            if ($token->is([T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED])) {
                if ($tokens[$i - 1]->is(T_AS)) {
                    $alias = $token->text;
                } else {
                    $name = ltrim($token->text, '\\');
                }
            } elseif ($token->is('{')) {
                $prefix = $name . '\\';
                $name = '';
            } elseif ($token->is([',', '}'])) {
                $this->import($function, $prefix, $name, $alias);
                $name = $alias = '';
            }
        }
        $this->import($function, $prefix, $name, $alias);
        return $i;
    }

    private function import(bool $function, string $prefix, string $name, string $alias): void
    {
        if ($function || $name === '') {
            return;
        }
        $full = $prefix . $name;
        $this->imports[strtolower($alias !== '' ? $alias : self::shortName($full))] = $full;
    }

    /** `class_alias(Foo::class, 'Bar')`: both names are defined by the project. */
    private function readAlias(array $tokens, int $i): void
    {
        for (; isset($tokens[$i]) && !$tokens[$i]->is([')', ';']); $i++) {
            if ($tokens[$i]->is(T_CONSTANT_ENCAPSED_STRING)) {
                $this->declared[strtolower(ltrim(str_replace('\\\\', '\\', substr($tokens[$i]->text, 1, -1)), '\\'))] = true;
            } elseif ($tokens[$i]->is([T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED]) && ($tokens[$i + 1] ?? null)?->is(T_DOUBLE_COLON)) {
                $this->use($this->resolve($tokens[$i]->text), 'class');
            }
        }
    }

    /** The classes a docblock types something with: Psalm 7 stops at one it does not know. */
    private function readDocblock(string $text): void
    {
        $tag = '/@(?:psalm-|phpstan-)?(?:param(?:-out)?|return|var|property(?:-read|-write)?|throws|extends|implements|mixin|method|template(?:-covariant)?[ \t]+\w+[ \t]+of)[ \t]+([^\r\n]+)/';
        if (preg_match_all($tag, $text, $lines) === false) {
            return;
        }
        foreach ($lines[1] as $line) {
            if (preg_match_all('/(?<![\w$\\\\:\'"-])\\\\?[A-Za-z_]\w*(?:\\\\[A-Za-z_]\w*)*(?![\w\\\\(-])/', self::typeOf($line), $names) === false) {
                continue;
            }
            foreach ($names[0] as $name) {
                if (!in_array($name, DOCBLOCK_TYPES, true)) {
                    $this->use($this->resolve($name), 'class');
                }
            }
        }
    }

    /** The type a tag's text starts with: up to the first space outside brackets that no `|`, `&` or `,` continues. */
    private static function typeOf(string $line): string
    {
        $depth = 0;
        $length = strlen($line);
        for ($i = 0; $i < $length; $i++) {
            $c = $line[$i];
            if (str_contains('<({[', $c)) {
                $depth++;
            } elseif (str_contains('>)}]', $c)) {
                $depth--;
            } elseif (($c === ' ' || $c === "\t") && $depth <= 0) {
                if (preg_match('/^[ \t]*[|&]/', substr($line, $i)) !== 1 && preg_match('/[|&:]$/', substr($line, 0, $i)) !== 1) {
                    return substr($line, 0, $i);
                }
            }
        }
        return $line;
    }

    private function inNamespace(string $name): string
    {
        return $this->namespace === '' ? $name : $this->namespace . '\\' . $name;
    }

    private function resolve(string $name): string
    {
        if ($name[0] === '\\') {
            return substr($name, 1);
        }
        $parts = explode('\\', $name, 2);
        if (strtolower($parts[0]) === 'namespace' && isset($parts[1])) {
            return $this->inNamespace($parts[1]);
        }
        $import = $this->imports[strtolower($parts[0])] ?? null;
        if ($import !== null) {
            return isset($parts[1]) ? $import . '\\' . $parts[1] : $import;
        }
        if (!isset($parts[1]) && in_array(strtolower($name), RESERVED, true)) {
            return '';
        }
        return $this->inNamespace($name);
    }

    private function use(string $name, string $kind): void
    {
        if ($name === '') {
            return;
        }
        $key = strtolower($name);
        if (!isset($this->used[$key]) || KINDS[$kind] > KINDS[$this->used[$key]['kind']]) {
            $this->used[$key] = ['name' => $name, 'kind' => $kind];
        }
    }

    public static function shortName(string $name): string
    {
        $at = strrpos($name, '\\');
        return $at === false ? $name : substr($name, $at + 1);
    }
}

/** Where this Psalm keeps `stubs/` and `config.xsd`: its PHAR, or the package a launcher belongs to. */
function psalmRoot(string $psalm): ?string
{
    $real = realpath($psalm);
    if ($real === false) {
        return null;
    }
    $here = str_replace('\\', '/', $real);
    $bin = dirname($here);
    foreach (["phar://$here", dirname($bin) . '/vimeo/psalm', $bin, "$bin/vendor/vimeo/psalm"] as $root) {
        if (is_dir("$root/stubs") && is_file("$root/config.xsd")) {
            return $root;
        }
    }
    return null;
}

/** @return iterable<string> the files under $dir with that extension */
function filesUnder(string $dir, string $extension): iterable
{
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)) as $file) {
        if ($file->getExtension() === $extension) {
            yield $file->getPathname();
        }
    }
}

function main(array $argv): int
{
    if (count($argv) !== 4) {
        fwrite(STDERR, "usage: php declare-missing.php <psalm> <list.json> <out.phpstub>\n");
        return 2;
    }
    [, $psalm, $list, $out] = $argv;
    $root = psalmRoot($psalm);
    if ($root === null) {
        fwrite(STDERR, "Psalm's own stubs were not found beside $psalm\n");
        return 1;
    }
    $files = json_decode((string) file_get_contents($list), true, 8, JSON_THROW_ON_ERROR);

    $known = new Names();
    foreach (filesUnder("$root/stubs", 'phpstub') as $stub) {
        $known->read((string) file_get_contents($stub), true);
    }
    foreach ([get_declared_classes(), get_declared_interfaces(), get_declared_traits()] as $names) {
        foreach ($names as $name) {
            $known->declared[strtolower($name)] = true;
        }
    }
    unset($known->declared['names']);

    $project = new Names();
    foreach ($files as $file) {
        $code = @file_get_contents($file);
        if ($code !== false) {
            $project->read($code);
        }
    }

    /** @var array<string, list<string>> by namespace */
    $byNamespace = [];
    $declared = 0;
    foreach ($project->used as $key => ['name' => $name, 'kind' => $kind]) {
        if (isset($project->declared[$key]) || isset($known->declared[$key])) {
            continue;
        }
        $short = Names::shortName($name);
        $namespace = $short === $name ? '' : substr($name, 0, -strlen($short) - 1);
        if (in_array(strtolower($short), RESERVED, true) || preg_match('/^[A-Za-z_\x80-\xff][\w\x80-\xff]*$/', $short) !== 1) {
            continue;
        }
        if ($namespace !== '' && in_array(strtolower($namespace), RESERVED, true)) {
            continue;
        }
        $byNamespace[$namespace][] = match ($kind) {
            'trait' => "trait $short {}",
            'interface' => "interface $short {}",
            'exception' => "class $short extends \\Exception {}",
            default => "class $short {}",
        };
        $declared++;
    }
    $stub = "<?php\n";
    foreach ($byNamespace as $namespace => $lines) {
        $stub .= 'namespace ' . ($namespace === '' ? '' : "$namespace ") . "{\n    " . implode("\n    ", $lines) . "\n}\n";
    }
    if (file_put_contents($out, $stub) !== strlen($stub)) {
        fwrite(STDERR, "could not write $out\n");
        return 1;
    }

    // The names its configuration takes: an issue class that is not one of them would be refused, and the run with it.
    $issues = [];
    if (preg_match('/<xs:complexType name="IssueHandlersType">(.*?)<\/xs:complexType>/s', (string) file_get_contents("$root/config.xsd"), $handlers) === 1) {
        preg_match_all('/<xs:element name="(\w+)"/', $handlers[1], $types);
        $issues = array_values(array_filter($types[1], static fn(string $type): bool =>
            !str_starts_with($type, 'Tainted') && $type !== 'UnanalyzedCode' && $type !== 'PluginIssue'));
    }
    echo json_encode(['declared' => $declared, 'issues' => $issues], JSON_THROW_ON_ERROR), "\n";
    return 0;
}

exit(main($argv));
