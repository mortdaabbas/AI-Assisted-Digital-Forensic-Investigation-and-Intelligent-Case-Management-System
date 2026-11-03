"""Convert a locally downloaded PDB into Volatility 3 intermediate symbol format.

The bundled ``pdbconv.py`` CLI parses ``C:\\...`` as a URL scheme "c" on Windows, so it
cannot take a local path. This calls the same ``PdbReader`` with a proper file URL.
"""
from __future__ import annotations

import json
import lzma
import os
from pathlib import Path
import sys
from urllib import request as urlrequest

from volatility3.framework import contexts
from volatility3.framework.symbols.windows.pdbconv import PdbReader


def convert(pdb: Path, output: Path) -> None:
    context = contexts.Context()
    location = "file:" + urlrequest.pathname2url(os.path.abspath(pdb))
    reader = PdbReader(context, location)
    payload = reader.get_json()
    with lzma.open(output, "wb") as handle:
        handle.write(bytes(json.dumps(payload, indent=2, sort_keys=True), "latin-1"))
    print(f"{pdb.name} -> {output} ({output.stat().st_size / 2**20:.2f} MB)")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: convert_pdb.py <file.pdb> <output.json.xz>")
    convert(Path(sys.argv[1]), Path(sys.argv[2]))
