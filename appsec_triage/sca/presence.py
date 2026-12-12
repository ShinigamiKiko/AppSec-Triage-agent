"""Step 3: is the vulnerable symbol actually present in this repository?"""

from __future__ import annotations

import logging
import ast
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from pathlib import Path
import threading

from .. import sourcetext
from ..testpaths import is_test
from ..context.detection import DEFAULT_SOURCE_SUFFIXES, DetectionError, get_source_suffixes

log = logging.getLogger(__name__)

_INTERNAL_SEGMENT = re.compile(r"(?:^|/)internal(?:/|$)")

_SKIP_DIRS = {
    ".git", "vendor", "node_modules", "venv", ".venv",
    "__pycache__", ".idea", ".vscode", ".tox", ".mypy_cache",
}


def _skip_path(path: Path) -> bool:
    """Generated triage reports are not application source or configuration."""
    return bool(_SKIP_DIRS.intersection(path.parts)) or any(
        part.lower().startswith("appsec-out") for part in path.parts
    )


_MAX_FILES = 8000
_MAX_BYTES = 600_000
_INDEX_LOCK = threading.RLock()


@lru_cache(maxsize=2)
def _project_index(root: Path, files: tuple[Path, ...]):
    """Read project text once and index identifiers; cap retained source memory."""
    texts, identifiers = {}, {}
    size, complete = 0, True
    for path in files:
        try:
            if path.stat().st_size > _MAX_BYTES or size >= 32 * 1024 * 1024:
                complete = False
                continue
            raw = sourcetext.read(path, max_bytes=_MAX_BYTES)
        except OSError:
            raw = None
        if raw is None:
            complete = False
            continue
        size += len(raw.encode("utf-8"))
        texts[path] = raw
        for word in set(re.findall(r"[A-Za-z_$][\w$]*", raw.lower())):
            identifiers.setdefault(word, set()).add(path)
    return texts, identifiers, complete


def reset_caches() -> None:
    with _INDEX_LOCK:
        _FILE_LISTS.clear()
        _ALIASES.clear()
        _project_index.cache_clear()
        _bound_scans.cache_clear()

_LINE_COMMENT = re.compile(r"(?://|#).*$")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)


def package_namespaces(ecosystem: str, package: str) -> list[str]:
    """How this package's code is named where it gets used."""
    name = (package or "").strip()
    if not name:
        return []
    key = (ecosystem or "").strip().lower()
    if key in ("composer", "packagist", "php"):
        vendor, _, project = name.partition("/")
        def camel(part: str) -> str:
            return "".join(bit[:1].upper() + bit[1:] for bit in re.split(r"[-_.]", part) if bit)
        out = [camel(vendor)]
        if project:
            out.append(f"{camel(vendor)}\\{camel(project)}")
        return [o for o in out if o]
    return [name]


def python_import_names(root: Path, package: str) -> list[str]:
    """Distribution names and Python imports have different namespaces."""
    normalize = lambda value: re.sub(r"[-_.]+", "-", value).lower()
    names: list[str] = []
    for environment in (root / ".venv", root / "venv"):
        metadata_dirs = [*environment.glob("lib/python*/site-packages/*.dist-info"),
                         *environment.glob("Lib/site-packages/*.dist-info")]
        for metadata in metadata_dirs:
            try:
                description = (metadata / "METADATA").read_text(encoding="utf-8")
                name = re.search(r"^Name:\s*(.+)$", description, re.MULTILINE)
                if name is None or normalize(name.group(1).strip()) != normalize(package):
                    continue
                for line in (metadata / "top_level.txt").read_text(encoding="utf-8").splitlines():
                    if re.fullmatch(r"[A-Za-z_]\w*", line) and line not in names:
                        names.append(line)
            except OSError:
                continue
    known = {"pyyaml": "yaml", "pillow": "PIL", "beautifulsoup4": "bs4",
             "scikit-learn": "sklearn", "python-dateutil": "dateutil"}
    if not names and normalize(package) in known:
        names.append(known[normalize(package)])
    return names


def _imports(text: str, ecosystem: str, names: list[str]) -> bool | None:
    """A negative result requires readable, statically resolvable imports."""
    key = ecosystem.lower()
    if key in {"pypi", "python"}:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return None
        imported: list[str] = []
        dynamic = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
            elif isinstance(node, ast.Call) and (
                isinstance(node.func, ast.Name) and node.func.id == "__import__"
                or isinstance(node.func, ast.Attribute) and node.func.attr == "import_module"
            ):
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    imported.append(node.args[0].value)
                else:
                    dynamic = True
        if any(value == name or value.startswith(name + ".") for value in imported for name in names):
            return True
        return None if dynamic else False
    if key in {"npm", "node", "javascript"}:
        imports = re.findall(r"(?:\bfrom\s*|\bimport\s*|\brequire\s*\(\s*|\bimport\s*\(\s*)['\"]([^'\"]+)['\"]", text)
        if any(value == name or value.startswith(name + "/") for value in imports for name in names):
            return True
        if re.search(r"\b(?:require|import)\s*\(\s*[^\s'\"]", text):
            return None
        return False
    return any(re.search(rf"(?<![\w\\]){re.escape(name)}(?![\w])", text, re.I) for name in names)


def _first_file_matching(
    root: Path, ecosystem: str, patterns: list[re.Pattern[str]]
) -> tuple[Path | None, int] | None:
    """First first-party file matching any pattern, as (relative path, index)."""
    try:
        suffixes = get_source_suffixes([root], for_ecosystem=ecosystem)
    except DetectionError:
        suffixes = DEFAULT_SOURCE_SUFFIXES
    files, incomplete = _source_files(root, suffixes)
    if not files:
        return None

    for path in files:
        text = sourcetext.read(path, _MAX_BYTES)
        if text is None:
            incomplete = True
            continue
        for index, pattern in enumerate(patterns):
            if pattern.search(text):
                return path.relative_to(root), index
    return None if incomplete else (None, -1)


def installed_namespaces(root: Path | str, ecosystem: str, package: str) -> list[str]:
    """The names the installed package actually declares, from its own composer.json."""
    import json

    if (ecosystem or "").strip().lower() not in ("composer", "packagist", "php") or not package:
        return []
    manifest = Path(root) / "vendor" / package / "composer.json"
    try:
        autoload = (json.loads(manifest.read_text(encoding="utf-8")) or {}).get("autoload") or {}
    except (OSError, ValueError, AttributeError):
        return []
    names: list[str] = []
    for kind in ("psr-4", "psr-0"):
        for prefix in (autoload.get(kind) or {}):
            name = str(prefix).strip().strip("\\")
            if name and name not in names:
                names.append(name)
    for entry in (autoload.get("classmap") or []):
        path = Path(root) / "vendor" / package / str(entry)
        if not path.exists():
            continue
        if path.is_file() and path.suffix == ".php":
            files_to_scan = [path]
        else:
            files_to_scan = list(path.rglob("*.php")) if path.is_dir() else []
        for php_file in files_to_scan[:20]:
            try:
                text = php_file.read_text(encoding="utf-8", errors="replace")
                for match in re.finditer(r"^\s*(?:abstract\s+|final\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)", text, re.MULTILINE):
                    name = match.group(1)
                    if name and name not in names:
                        names.append(name)
            except OSError:
                continue
    return names


def package_usage(root: Path | str, ecosystem: str, package: str) -> tuple[bool | None, str, bool]:
    """(used, detail, test_only): is this package named in first-party production code?"""
    names = package_namespaces(ecosystem, package)
    if ecosystem.lower() in {"pypi", "python"}:
        names = python_import_names(Path(root), package)
        if not names:
            return None, "соответствие distribution → import не установлено", False
    names += [n for n in installed_namespaces(root, ecosystem, package) if n not in names]
    if not names:
        return None, "имя пакета не разобрано", False

    root = Path(root)
    try:
        suffixes = get_source_suffixes([root], for_ecosystem=ecosystem)
    except DetectionError:
        suffixes = DEFAULT_SOURCE_SUFFIXES
    files, incomplete = _source_files(root, suffixes)
    if not files:
        return None, "в проекте нет файлов на языке пакета", False

    test_hit = ""
    for path in files:
        text = sourcetext.read(path, _MAX_BYTES)
        if text is None:
            incomplete = True
            continue
        used = _imports(text, ecosystem, names)
        if used is None:
            incomplete = True
        if not used:
            continue
        rel = path.relative_to(root).as_posix()
        if is_test(rel):
            test_hit = test_hit or f"импорт {package} встречается в {rel}"
            continue
        return True, f"импорт {package} встречается в {rel}", False
    if incomplete:
        return None, "INCOMPLETE: лимит, непрочитанный файл или динамический импорт; отсутствие не доказано", False
    if test_hit:
        return False, f"{test_hit} — только в тестовом коде", True
    return False, f"ни одно из имён ({', '.join(names)}) не встречается в коде проекта", False


def import_path_used(
    root: Path | str, ecosystem: str, paths: list[str] | tuple[str, ...]
) -> tuple[bool | None, str]:
    """Is any of these exact import paths brought in by first-party code?"""
    wanted = [p for p in paths if p and not _INTERNAL_SEGMENT.search(p)]
    if not wanted:
        if any(paths):
            return None, ("уязвимый код лежит во внутреннем пакете "
                          f"({', '.join(p for p in paths if p)}) — снаружи он "
                          "не импортируется по правилам языка, "
                          "отсутствие импорта ничего не доказывает")
        return None, "путь пакета неизвестен"

    alternation = "|".join(re.escape(p) for p in sorted(set(wanted), key=len, reverse=True))
    pattern = re.compile(rf"""["'](?:{alternation})(?:/[^"']*)?["']""")
    hit = _first_file_matching(Path(root), ecosystem, [pattern])
    if hit is None:
        return None, "поиск импортов неполон либо нет файлов на языке пакета"
    path, _ = hit
    if path is None:
        return False, f"ни один из путей ({', '.join(wanted)}) не импортируется в коде проекта"
    return True, f"импортируется в {path}"


class SymbolPresence(str, Enum):
    """What the search established."""

    CALLED = "called"
    CALL_UNCONFIRMED = "call_unconfirmed"
    REFERENCED = "referenced"
    ABSENT = "absent"
    NOT_SEARCHABLE = "not_searchable"
    NOT_DISTRIBUTED = "not_distributed"


@dataclass(slots=True)
class Hit:
    file: str
    line: int
    text: str
    in_tests: bool = False
    column: int = 0

    def __str__(self) -> str:
        return f"{self.file}:{self.line}" + (" (тест)" if self.in_tests else "")


@dataclass(slots=True)
class PresenceResult:
    presence: SymbolPresence
    symbol: str = ""
    hits: list[Hit] = field(default_factory=list)
    files_scanned: int = 0
    truncated: bool = False
    detail: str = ""
    evidence: str = ""

    @property
    def found(self) -> bool:
        return self.presence in (SymbolPresence.CALLED,
                                 SymbolPresence.CALL_UNCONFIRMED,
                                 SymbolPresence.REFERENCED)

    @property
    def only_in_tests(self) -> bool:
        """Every call site is test code, so nothing an attacker can reach."""
        return not self.truncated and bool(self.hits) and all(hit.in_tests for hit in self.hits)

    @property
    def production_hits(self) -> list[Hit]:
        return [hit for hit in self.hits if not hit.in_tests]


def _strip_comments(text: str) -> str:
    """Blank the comments, keeping every line where it was."""
    text = _BLOCK_COMMENT.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    return "\n".join(_LINE_COMMENT.sub("", line) for line in text.splitlines())


_DECLARATION_LINE = re.compile(
    r"^\s*(?:@\w+\s*)*"
    r"(?:(?:public|protected|private|static|final|abstract|readonly|async|"
    r"export|default|func|function|def|fn|sub)\s+)*"
    r"(?:func|function|def|fn)\b"
    r"|^\s*func\s*\([^)]*\)\s*\w+\s*\("
    r"|^\s*(?:export\s+)?(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?"
    r"(?:function\b|\([^)]*\)\s*=>)",
    re.IGNORECASE,
)


def _declares_a_function(line: str) -> bool:
    return bool(_DECLARATION_LINE.match(line))


def _call_patterns(function: str) -> re.Pattern[str]:
    """Call syntax for the languages we scan, in one alternation."""
    name = re.escape(function)
    declaration = r"(?<!function )(?<!def )(?<!func )(?<!fn )"
    return re.compile(
        rf"(?:->|::|\.|\$)\s*{name}\s*\("
        rf"|{declaration}(?<![\w$>:.]){name}\s*\(",
        re.IGNORECASE,
    )


_UBIQUITOUS = {
    "__construct", "__destruct", "__invoke", "__toString", "__get", "__set",
    "clear", "close", "count", "create", "delete", "execute", "filter", "flush",
    "format", "get", "getattribute", "getname", "gettype", "getvalue", "handle",
    "init", "load", "log", "match", "merge", "open", "parse", "process", "read",
    "render", "reset", "resolve", "run", "save", "send", "set", "start", "stop",
    "update", "validate", "write",
}


def _is_ubiquitous(function: str) -> bool:
    return function.strip().lower() in _UBIQUITOUS


def _class_pattern(klass: str) -> re.Pattern[str]:
    """A class name, allowing the PHP namespace separator in front of it."""
    name = re.escape(klass)
    return re.compile(rf"(?<![\w$]){name}(?![\w])")


def _class_is_bound(klass: str, text: str) -> bool:
    """Is *this* class in scope, rather than the word appearing somewhere?"""
    name = re.escape(klass)
    qualified = rf"\\?(?:[\w\\]*\\)?{name}"
    binding = re.compile(
        rf"(?:^|\n)\s*(?:use|import|from)\s+[^\n;]*(?<![\w]){name}(?![\w])"
        rf"|(?<![\w$])new\s+{qualified}\s*\("
        rf"|(?<![\w$\\]){qualified}\s*::"
        rf"|(?::|\|)\s*{qualified}(?![\w])"
        rf"|(?<![\w$]){name}\s+\$[\w]+",
    )
    return bool(binding.search(text))


def _package_is_imported(package: str, text: str) -> bool:
    """Does this file bring the package in at all?"""
    if not package:
        return True
    name = package.strip()
    candidates = {re.escape(name)}
    alternation = "|".join(sorted(candidates))
    pattern = re.compile(
        rf"""(?:require\s*\(\s*['"](?:{alternation})(?:/[^'"]*)?['"]\s*\))"""
        rf"""|(?:from\s+['"](?:{alternation})(?:/[^'"]*)?['"])"""
        rf"""|(?:import\s+['"](?:{alternation})(?:/[^'"]*)?['"])"""
        rf"""|(?:^\s*(?:import|from)\s+(?:{alternation})\b)"""
        rf"""|(?:['"][^'"\s]*(?:{alternation})[^'"\s]*['"]\s*$)""",
        re.MULTILINE,
    )
    return bool(pattern.search(text))


_FILE_LISTS: dict[tuple[str, frozenset], tuple[list[Path], bool]] = {}


def _source_files(root: Path, suffixes: set[str]) -> tuple[list[Path], bool]:
    """First-party files of these types, listed once per run."""
    key = (str(root), frozenset(suffixes))
    if key in _FILE_LISTS:
        return _FILE_LISTS[key]

    files: list[Path] = []
    truncated = False
    def failed(error):
        nonlocal truncated
        truncated = True

    for parent, dirnames, filenames in os.walk(root, onerror=failed):
        if any((Path(parent) / d).is_symlink() for d in dirnames if d not in _SKIP_DIRS):
            truncated = True
        dirnames[:] = [d for d in dirnames
                       if d.lower() not in _SKIP_DIRS and not d.lower().startswith("appsec-out")]
        for name in filenames:
            if len(files) >= _MAX_FILES:
                truncated = True
                break
            if Path(name).suffix.lower() in suffixes:
                path = Path(parent) / name
                if path.is_symlink():
                    truncated = True
                    continue
                files.append(path)
        if truncated:
            break

    _FILE_LISTS[key] = (files, truncated)
    return files, truncated


_USE_ALIAS = re.compile(r"^\s*use\s+\\?([\w\\]+)\s+as\s+(\w+)\s*;", re.MULTILINE | re.IGNORECASE)


def _class_aliases(text: str) -> dict[str, str]:
    """`use Vendor\\Pkg\\Yaml as SfYaml;` → {"sfyaml": "yaml"}: the alias names that class."""
    return {alias.lower(): name.rpartition("\\")[2].lower() for name, alias in _USE_ALIAS.findall(text)}


def _call_on_this_class(line: str, call_re: re.Pattern[str], static_re: re.Pattern[str] | None,
                        klass: str, aliases: dict[str, str]) -> re.Match[str] | None:
    """The first call on the line that is not a static call naming a different class."""
    foreign: list[tuple[int, int]] = []
    if static_re is not None:
        own = {klass.lower(), "self", "static", "parent"}
        for named in static_re.finditer(line):
            short = named.group(1).rpartition("\\")[2].lower()
            if short not in own and aliases.get(short) != klass.lower():
                foreign.append((named.start(), named.end()))
    for match in call_re.finditer(line):
        if not any(start <= match.start() < end for start, end in foreign):
            return match
    return None


def find_symbol(
    root: Path | str,
    function: str = "",
    klass: str = "",
    file_hint: str = "",
    *,
    not_distributed: bool = False,
    max_hits: int = 25,
    ecosystem: str = "",
    package: str = "",
) -> PresenceResult:
    """Search `root` for a call to `function`, or a reference to `klass`."""
    label = f"{klass}::{function}" if klass and function else (function or klass or file_hint)
    if not_distributed:
        return PresenceResult(
            SymbolPresence.NOT_DISTRIBUTED, label,
            detail="уязвимый код не входит в устанавливаемый пакет",
        )
    if not (function or klass or file_hint):
        return PresenceResult(
            SymbolPresence.NOT_SEARCHABLE, "",
            detail="для этой CVE не определён уязвимый символ",
        )

    root = Path(root)
    if not root.exists():
        return PresenceResult(SymbolPresence.NOT_SEARCHABLE, label,
                              detail=f"путь {root} не существует")

    try:
        suffixes = get_source_suffixes([root], for_ecosystem=ecosystem)
    except DetectionError:
        suffixes = DEFAULT_SOURCE_SUFFIXES
    files, truncated = _source_files(root, suffixes)
    if not files:
        return PresenceResult(
            SymbolPresence.ABSENT, label, [], 0, truncated,
            detail=(f"в проекте нет файлов на языке пакета "
                    f"({', '.join(sorted(suffixes))}) — вызывать неоткуда"))
    from . import lang as lang_mod

    rules = lang_mod.rules_for_ecosystem(ecosystem)
    if rules is not None and package and (function or klass):
        return _find_with_rules(root, files, truncated, rules, label, function=function, klass=klass,
                                package=package, ecosystem=ecosystem, file_hint=file_hint,
                                max_hits=max_hits)

    call_re = _call_patterns(function) if function else None
    class_re = _class_pattern(klass) if klass else None
    static_re = (re.compile(rf"(?<![\w$\\])\\?((?:[A-Za-z_]\w*\\)*[A-Za-z_]\w*)\s*::\s*{re.escape(function)}\s*\(",
                            re.IGNORECASE)
                 if klass and function else None)
    tail = file_hint.lstrip("./").lower() if file_hint else ""

    calls: list[Hit] = []
    unbound: list[Hit] = []
    refs: list[Hit] = []
    with _INDEX_LOCK:
        texts, identifiers, complete = _project_index(root, tuple(files))
    truncated = truncated or not complete
    candidates = (identifiers.get(function.lower(), set()) | identifiers.get(klass.lower(), set())
                  if function or klass else set(texts))
    for path, raw in texts.items():
        if path not in candidates and not (tail and str(path.relative_to(root)).lower().endswith(tail)):
            continue

        rel = str(path.relative_to(root))
        if tail and rel.lower().endswith(tail):
            refs.append(Hit(rel, 1, f"файл совпадает с {file_hint}"))

        if function and function.lower() not in raw.lower() and not (klass and klass in raw):
            continue

        body = _strip_comments(raw)
        if klass:
            anchored = _class_is_bound(klass, body)
        else:
            anchored = _package_is_imported(package, body)
        in_tests = is_test(rel)
        aliases = _class_aliases(body) if static_re is not None else {}

        for number, line in enumerate(body.splitlines(), 1):
            if _declares_a_function(line):
                continue
            if call_re is not None and (match := _call_on_this_class(line, call_re, static_re, klass, aliases)):
                column = line.find(function, match.start()) if function else match.start()
                hit = Hit(rel, number, line.strip()[:160], in_tests,
                          column if column >= 0 else match.start())
                (calls if anchored else unbound).append(hit)
            elif class_re is not None and class_re.search(line):
                refs.append(Hit(rel, number, line.strip()[:160], in_tests))
            if len(calls) >= max_hits:
                break
        if len(calls) >= max_hits:
            break

    if calls:
        return PresenceResult(SymbolPresence.CALLED, label, calls[:max_hits],
                              len(files), truncated,
                              detail=f"вызов найден в {len(calls)} месте(ах)")
    if unbound:
        return PresenceResult(
            SymbolPresence.CALL_UNCONFIRMED, label, unbound[:max_hits],
            len(files), truncated,
            detail=(f"метод {function} вызывается, но класс объекта не подтверждён — "
                    f"{klass} не импортирован в этих файлах; вызов может идти через "
                    "интерфейс или контейнер"))
    if refs:
        detail = "символ упоминается, но вызова не найдено"
        if klass and function and _is_ubiquitous(function):
            detail = (f"имя {function} встречается, но класса {klass} нет в этих файлах — "
                      "совпадение по одному имени слишком общее, чтобы считать вызовом")
        return PresenceResult(SymbolPresence.REFERENCED, label, refs[:max_hits],
                              len(files), truncated, detail=detail)
    return PresenceResult(
        SymbolPresence.ABSENT, label, [], len(files), truncated,
        detail=(f"вызова {label} нет в {len(files)} файлах проекта; "
                "функция может вызываться внутри библиотеки"),
    )


_CONSTRUCTORS = {"constructor", "__construct", "new"}
_ALIASES: dict[str, dict[str, list[str]]] = {}


def _aliases_for(root: Path) -> dict[str, list[str]]:
    from . import lang as lang_mod

    key = str(root)
    if key not in _ALIASES:
        _ALIASES[key] = lang_mod.project_aliases(root)
    return _ALIASES[key]


@lru_cache(maxsize=4)
def _bound_scans(root: Path, files: tuple[Path, ...], ecosystem: str, package: str):
    from . import lang as lang_mod

    rules = lang_mod.rules_for_ecosystem(ecosystem)
    texts, _, complete = _project_index(root, files)
    namespaces = package_namespaces(ecosystem, package)
    namespaces += [n for n in installed_namespaces(root, ecosystem, package) if n not in namespaces]
    scans = [lang_mod.FileScan(path.relative_to(root).as_posix(), rules.strip_comments(raw), rules)
             for path, raw in texts.items() if lang_mod.rules_for_path(path) is rules]
    lang_mod.bind_project(scans, package, namespaces=namespaces, aliases=_aliases_for(root))
    return scans, complete


def _find_with_rules(root: Path, files: list[Path], truncated: bool, rules, label: str, *,
                     function: str, klass: str, package: str, ecosystem: str, file_hint: str,
                     max_hits: int) -> PresenceResult:
    """Calls attributed through bindings, per language (see `sca/lang`).

    A call counts when its receiver is bound to the package in that file —
    imported, required, `use`d, or one assignment away from one. Name-only
    matches of a common method name, or of anything the language or browser
    owns (`Date.parse`, `Object.assign`, `new FormData()`), are not calls.
    """
    import re as _re

    with _INDEX_LOCK:
        scans, complete = _bound_scans(root, tuple(files), ecosystem, package)
    truncated = truncated or not complete

    constructor = bool(klass) and (not function or function == klass or function.lower() in _CONSTRUCTORS)
    tail = file_hint.lstrip("./").lower() if file_hint else ""
    bound: list[Hit] = []
    unbound: list[Hit] = []
    refs: list[Hit] = []
    imported_somewhere = False
    for scan in scans:
        in_tests = is_test(scan.rel)
        if tail and scan.rel.lower().endswith(tail):
            refs.append(Hit(scan.rel, 1, f"файл совпадает с {file_hint}"))
        if scan.bindings.import_lines:
            imported_somewhere = True
        if constructor:
            pattern = _re.compile(rf"\bnew\s+(?P<cls>\\?[\w\\.]*?{_re.escape(klass)})\s*\(")
            for number, line in enumerate(scan.text.splitlines(), 1):
                for match in pattern.finditer(line):
                    name = match.group("cls").lstrip("\\")
                    short = name.rsplit("\\", 1)[-1].rsplit(".", 1)[-1]
                    root_name = name.split(".")[0]
                    is_bound = (name in scan.bindings.classes or short in scan.bindings.classes
                                or root_name in scan.bindings.receivers)
                    hit = Hit(scan.rel, number, line.strip()[:160], in_tests, match.start())
                    if is_bound:
                        bound.append(hit)
                    elif not rules.is_builtin(short) and not rules.is_builtin(root_name):
                        unbound.append(hit)
            if function and function.lower() in _CONSTRUCTORS | {klass.lower()}:
                continue
        if function:
            for match in rules.calls(scan.text, scan.bindings, function, klass):
                hit = Hit(scan.rel, match.line, match.text, in_tests, match.column)
                if match.bound:
                    bound.append(hit)
                elif not rules.is_ubiquitous(function):
                    unbound.append(hit)
        elif klass and (klass in scan.bindings.classes.values()):
            for number in scan.bindings.import_lines:
                refs.append(Hit(scan.rel, number, f"импорт {klass}", in_tests))
        if len(bound) >= max_hits:
            truncated = True
            break

    def unique(hits: list[Hit]) -> list[Hit]:
        seen: set[tuple[str, int]] = set()
        out = []
        for hit in hits:
            if (hit.file, hit.line) not in seen:
                seen.add((hit.file, hit.line))
                out.append(hit)
        return out

    bound, unbound = unique(bound), unique(unbound)
    if bound:
        return PresenceResult(SymbolPresence.CALLED, label, bound[:max_hits], len(scans), truncated,
                              detail=(f"вызов {label} через имя, связанное с пакетом {package} "
                                      f"(импорт/require/use), найден в {len(bound)} месте(ах)"),
                              evidence="import")
    if unbound:
        return PresenceResult(
            SymbolPresence.CALL_UNCONFIRMED, label, unbound[:max_hits], len(scans), truncated,
            detail=(f"{function or klass} вызывается, но получатель не связан с пакетом {package} в этих файлах — "
                    "вызов может идти через обёртку, внедрение или глобальный объект"),
            evidence="name")
    if refs:
        return PresenceResult(SymbolPresence.REFERENCED, label, refs[:max_hits], len(scans), truncated,
                              detail="символ упоминается, но вызова не найдено", evidence="import")
    where = ("пакет импортируется, но" if imported_somewhere else f"пакет {package} в коде не импортируется, и")
    return PresenceResult(
        SymbolPresence.ABSENT, label, [], len(scans), truncated,
        detail=(f"{where} вызова {label} через связанные с ним имена нет в {len(scans)} файлах; "
                "функция может вызываться внутри библиотеки"),
        evidence="import")
