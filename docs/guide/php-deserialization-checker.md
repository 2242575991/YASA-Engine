# PHP unsafe deserialization and Phar stream checker

`taint_flow_php_unsafe_deserialization` is an opt-in CWE-502 checker. It follows
PHP input through the existing taint engine and applies a separate, local UAST
analysis to deserialization options and filesystem path guards. Existing PHP
packs keep their current behavior.

## Run

From a checkout with dependencies installed:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts ./php-project --language php --checkerPackIds taint-flow-php-unsafe-deserialization --report ./report/php-deserialization
```

The checker also works by itself, without the default PHP pack, callgraph checker,
sanitizer checker, or an external rule file:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts ./php-project --language php --checkerIds taint_flow_php_unsafe_deserialization --report ./report/php-deserialization
```

To supply an explicit rule file, add:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_php_deserialization.json
```

That file contains the same sinks as the built-in fallback. A supplied
`FuncCallTaintSink` list replaces the fallback list for this checker. Source rules
are combined with the default superglobals. Custom source and sanitizer rules use
the existing engine schema; enabling sanitizer hooks requires the sanitizer
checker as usual. Local guard recognition works independently of those hooks.

## Sources and findings

The default sources are `$_GET`, `$_POST`, `$_COOKIE`, `$_REQUEST`, `$_FILES`, and
`$_SERVER`. File bodies, functions, and class methods are collected independently
of a callgraph pack. Function and method entry parameters are conservatively
treated as untrusted, including methods without framework annotations. This can
report a helper whose callers in a particular application only supply trusted
values. Automatic collection and parameter marking are disabled in
`entryPointMode: ONLY_CUSTOM`.

Findings have checker ID `taint_flow_php_unsafe_deserialization`, CWE `CWE-502`,
and an ordinary source-to-sink taint trace. The sink attributes distinguish
`PhpUnsafeDeserialization` from `PhpPharDeserialization`.

| Kind                       | Functions                                                                                                                                                                                                  | Checked arguments (zero based) |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| Direct deserialization     | `unserialize`, `igbinary_unserialize`, `yaml_parse`, `yaml_parse_file`                                                                                                                                     | 0                              |
| Potential Phar stream path | `file_exists`, `is_file`, `is_dir`, `is_readable`, `filesize`, `filetype`, `filemtime`, `stat`, `lstat`, `file_get_contents`, `fopen`, `md5_file`, `sha1_file`, `getimagesize`, `exif_read_data`, `unlink` | 0                              |
| Potential Phar stream path | `copy`                                                                                                                                                                                                     | 0 and 1                        |

For filesystem functions, a tainted argument is reported when the checker cannot
exclude a leading `phar://` scheme. A literal `phar://` prefix is also reported
when its suffix is tainted. This is a review finding about potential wrapper
control, not proof that an archive, suitable object classes, or an executable
object chain exists.

## Recognized local protections

`unserialize` is suppressed when its options provably contain the literal boolean
`'allowed_classes' => false`. Both PHP array syntaxes, prior local assignments,
copied arrays, constants, and class constants are recognized:

```php
$options = array('allowed_classes' => false);
unserialize($_POST['data'], $options);
```

`true`, a nonempty class list, unknown options, a dynamic option value, and the
string `'false'` do not establish this protection. Reassigning the options or
writing an array field invalidates the proof. Both branches must preserve the
protection for it to survive a branch join. This suppression concerns object
instantiation only: the [PHP unserialize manual](https://www.php.net/manual/en/function.unserialize.php)
still recommends avoiding untrusted serialized input regardless of options.

Filesystem findings are suppressed for a fixed leading path that cannot become
the Phar scheme, for example:

```php
file_exists(__DIR__ . '/' . $_GET['name']);
file_exists('/srv/uploads/' . $_GET['name']);
file_exists(UPLOAD_DIR . '/' . $_GET['name']);
file_exists(basename($_GET['name']));
$resolved = realpath($_GET['name']);
file_exists($resolved);
```

`__DIR__` and `__FILE__` are recognized. Undefined uppercase constants ending in
`_DIR`, such as `UPLOAD_DIR`, are assumed to be deployment-controlled filesystem
directories. If their definition is visible locally, its actual value takes
precedence, including an unsafe `phar://` value. A variable named `$UPLOAD_DIR`
does not receive this assumption. A partial literal such as `'ph' . $input`, a
safe trailing suffix, or `'phar://' . basename($input)` is insufficient.

The analysis also recognizes these guards when the rejected branch terminates
with `return`, `throw`, `exit`, or `die`:

```php
if (stripos($path, 'phar://') !== false) { return; }
file_exists($path);

if (str_starts_with(strtolower($path), 'phar://')) { return; }
file_exists($path);

if (strpos($path, '://') !== false) { return; }
file_exists($path);

if (!preg_match('/^[a-zA-Z0-9._-]+$/', $path)) { return; }
file_exists($path);
```

The corresponding safe `if`/`else` branches are supported too. Allowlist matching
is deliberately restricted to the documented pattern, its `A-Za-z` spelling,
and an optional `D` flag. A strict comparison requiring `preg_match(...) === 1`
is also recognized. Discarding `realpath`'s return value does not protect the
original argument.

Checking another variable, checking after the sink, merely logging, reassigning
the checked value, searching from a nonzero offset, and a case-sensitive
`strpos($path, 'phar://')` check do not suppress a finding. An `&&` rejection with
an unrelated condition can leave unsafe paths reachable. These cases are tested
as positives. Path protections never suppress direct deserialization calls.

## Scope and limitations

- PHP 8.0 removed automatic Phar metadata unserialization during stream access.
  The filesystem rules target legacy PHP behavior and remain conservative when
  the deployment version is unknown. Confirm the runtime before treating a Phar
  path finding as object injection; see the [PHP 8 migration notes](https://www.php.net/manual/en/migration80.incompatible.php#migration80.incompatible.phar).
- YAML object decoding depends on the extension and `yaml.decode_php` setting.
  The checker does not infer `php.ini`; review YAML findings against the
  [YAML runtime configuration](https://www.php.net/manual/extensions/yaml.configuration.php).
- Guard proofs are local to a file/function. The checker does not infer custom
  validators, arbitrary regular expressions, cross-file constants, deployment
  paths, or a target PHP version. Unknown calls can invalidate proofs because
  their arguments may be passed by reference.
- Loops, exception handlers, and switches discard local proofs conservatively.
  Reference aliasing, dynamic callables, named/unpacked arguments, and namespace
  aliases are not modeled precisely. The supported sinks are positional calls to
  the listed global functions, with case-insensitive names and an optional
  leading namespace separator.
- This checker does not detect an untainted archive's dangerous metadata, build
  object chains, or cover all PHP serialization and filesystem APIs. A clean
  result is limited to the modeled sources, sinks, and engine propagation.

## Validation

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const m = new Mocha({timeout: 60000}); m.addFile('test/php/test-php-deserialization-checker.ts'); m.run(f => { process.exitCode = f ? 1 : 0; });"
```

The tests parse PHP and run the real analyzer, checking both findings and their
source/sink trace boundaries. They also launch a fresh CLI process using only
`--checkerIds` and no rule file. The PHP fixtures are analyzed as text and do not
execute PHP or deserialize an object payload.
