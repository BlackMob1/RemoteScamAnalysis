"""TRACE static analysis."""
from hashlib import sha256
from pathlib import Path

# Deterministic source fingerprint for checkpoint compatibility.
_root = Path(__file__).resolve().parent
_digest = sha256()
for _file in sorted(_root.rglob("*.py")):
    _digest.update(_file.relative_to(_root).as_posix().encode() + b"\0")
    _digest.update(_file.read_bytes())
ANALYSIS_ID = _digest.hexdigest()
