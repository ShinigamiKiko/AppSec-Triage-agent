"""Prepare the exact constant SCA queries and configured suites while building the image."""

from __future__ import annotations

import argparse
import subprocess

from ..config import load_scanner_config
from ..resources import codeql_flags
from . import codeql_api, codeql_reach
from .codeql_runner import query_file


def queries(language: str) -> list[str]:
    calls, paths = codeql_api._queries(language)
    predicate = codeql_api.call_predicate(language=language)
    dialect = codeql_reach._DIALECTS[language]
    texts = [codeql_api.imports_query(language), calls.replace("@CALLS@", predicate),
             paths.replace("@CALLS@", predicate),
             codeql_reach._QUERY.format(
                 imports=dialect["imports"], helpers=dialect["helpers"], source=dialect["source"],
                 call=dialect["call"], argument=dialect["argument"],
                 argument_sink=dialect["argument"].replace("n.", "sink.")),
             codeql_reach._EVALUATED_QUERY.format(imports=dialect["imports"], call=dialect["call"])]
    return [str(query_file(language, text)) for text in texts]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--languages", default="go javascript")
    args = parser.parse_args()
    cfg = load_scanner_config("codeql")
    for language in args.languages.split():
        targets = queries(language) if language in codeql_api.SUPPORTED else []
        targets += list((cfg.suites or {}).get(language) or [
            f"codeql/{language}-queries:codeql-suites/{language}-security-extended.qls"])
        flags = codeql_reach.model_flags(language, (cfg.model_packs or {}).get(language) or [])
        subprocess.run(["codeql", "query", "compile", *codeql_flags(),
                        *(flags or [codeql_reach.packs_flag()]), *targets], check=True)


if __name__ == "__main__":
    main()
