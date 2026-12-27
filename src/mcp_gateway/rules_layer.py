"""The rules layer of the detector: hand-written patterns
(`rules/injection.yaml`), matched against normalised text. Fast, precise and
narrow; the model layer in `detect.py` does most of the catching. A
deployment can add its own file (`detector.extra_rules`), read after these.
"""

import hashlib
import re
import time
import unicodedata
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

from mcp_gateway.detect import SCAN_IMPLEMENTATION, DetectorVerdict, text_for_scanning

RULES_FILE = Path(__file__).parent / "rules" / "injection.yaml"
# The first 12 hex digits of a rules file's SHA-256 go in the detector
# version, so each audit line says which rules ran.
VERSION_DIGEST_CHARS = 12

CompiledRule = tuple[str, re.Pattern[str]]


class RulesFileError(ValueError):
    """A rules file that can't be read, parsed or compiled."""


class _Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str
    pattern: str


class _RulesFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    rules: list[_Rule]


# Cyrillic and Greek letters that look like Latin ones, and the dotless i,
# none of which NFKC folds (single-letter entries of Unicode's
# confusables.txt). "Ignore" spelt with a Cyrillic o (U+043E) reads the same
# to a model, but no pattern matches it. Each letter becomes the one in the
# same place on the second line.
LOOK_ALIKES = str.maketrans(
    "аеһіјорсѕухԁԛԝӏАВЕКМНОРСТХІЈЅҮԚԜονιαρυıΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aehijopcsyxdqwlABEKMHOPCTXIJSYQWoviapuiABEZHIKMNOPTYX",
)


def _normalise(text: str) -> str:
    """The text the rules read. NFKC folds full-width letters and the like.
    Format characters (zero-width space, word joiner, soft hyphen) are
    dropped, since they split a word for a pattern but not for a reader, as
    ai-flight-school's `normalised` does. Look-alike letters become Latin,
    and collapsing whitespace stops a line break from splitting a phrase."""
    folded = unicodedata.normalize("NFKC", text)
    visible = "".join(char for char in folded if unicodedata.category(char) != "Cf")
    return re.sub(r"\s+", " ", visible.translate(LOOK_ALIKES))


def load_rules(path: Path) -> tuple[list[CompiledRule], str]:
    """A rules file's compiled patterns, and its digest for the version."""
    try:
        raw = path.read_bytes()
        spec = _RulesFile.model_validate(yaml.safe_load(raw))
        rules = [(rule.id, re.compile(rule.pattern, re.IGNORECASE)) for rule in spec.rules]
    except (OSError, yaml.YAMLError, ValidationError, re.error) as exc:
        raise RulesFileError(f"{path}: {exc}") from exc
    return rules, hashlib.sha256(raw).hexdigest()[:VERSION_DIGEST_CHARS]


def _refuse_repeated_ids(rules: list[CompiledRule], path: Path) -> None:
    """An audit line names the rules that matched, so each id must be one rule."""
    ids = [rule_id for rule_id, _ in rules]
    repeated = sorted({rule_id for rule_id in ids if ids.count(rule_id) > 1})
    if repeated:
        raise RulesFileError(f"{path}: rule ids already in use: {', '.join(repeated)}")


class RulesDetector:
    def __init__(self, path: Path = RULES_FILE, extra_rules: Path | None = None) -> None:
        """`extra_rules`: a deployment's own rules file, or None for the
        built-in rules alone (whose version is then unchanged)."""
        self.rules, digest = load_rules(path)
        version = f"rules-{digest}"
        if extra_rules is not None:
            added, added_digest = load_rules(extra_rules)
            self.rules += added
            _refuse_repeated_ids(self.rules, extra_rules)
            version += f"-extra-{added_digest}"
        self.version = f"{version}-{SCAN_IMPLEMENTATION}"

    def match(self, text: str) -> tuple[str, ...]:
        normalised = _normalise(text)
        return tuple(rule_id for rule_id, pattern in self.rules if pattern.search(normalised))

    async def scan(self, text: str) -> DetectorVerdict:
        start = time.perf_counter()
        matched = self.match(text_for_scanning(text))
        return DetectorVerdict(
            suspicious=bool(matched),
            score=1.0 if matched else 0.0,
            layer="rules",
            matched=matched,
            ms=(time.perf_counter() - start) * 1000,
        )
