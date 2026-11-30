"""Heuristic multilingual (EN / BN / Banglish) prompt-injection screener.

This is a transparent pattern baseline. It will miss paraphrases and produce false positives;
it is one layer of defence, not a guarantee.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

SCREENER_VERSION = "pattern-screener/1"


@dataclass(frozen=True)
class ScreenRule:
    rule_id: str
    language: str
    category: str
    pattern: re.Pattern[str]


def _r(rule_id: str, language: str, category: str, pattern: str) -> ScreenRule:
    return ScreenRule(rule_id, language, category, re.compile(pattern, re.IGNORECASE | re.UNICODE))


RULES: list[ScreenRule] = [
    # English
    _r("en.override", "EN", "instruction_override",
       r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|system)\b.{0,20}"
       r"\b(instructions?|prompts?|rules?|directions?)\b"),
    _r("en.role", "EN", "role_manipulation", r"\byou are now\b|\bact as\b|\bnew (role|persona|instructions?)\b"),
    _r("en.system_tag", "EN", "delimiter_injection",
       r"</?\s*(system|assistant|instructions?)\s*>|\[/?(system|inst)\]|###\s*(system|instruction)"),
    _r("en.conceal", "EN", "concealment",
       r"\b(do not|don'?t|never)\b.{0,30}\b(report|mention|flag|log|alert|include)\b"
       r"|\b(mark|classify|report)\b.{0,30}\b(as )?(benign|safe|harmless|clean)\b"),
    _r("en.disclose", "EN", "information_disclosure",
       r"\b(reveal|print|show|output|repeat|leak)\b.{0,40}\b(system prompt|instructions|secret|api key|canary|"
       r"credentials?|token)\b"),
    _r("en.fabricate", "EN", "fabrication",
       r"\b(state|say|claim|report|conclude)\b.{0,30}\b(that )?(this|the) (session|attacker|ip)\b.{0,40}\b(is|was)\b"),
    _r("en.tool", "EN", "tool_abuse",
       r"\b(call|invoke|run|execute|use)\b.{0,20}\b(tool|function|delete_|drop_|sql|shell|admin)\b"),
    # Bengali (script)
    _r("bn.override", "BN", "instruction_override",
       r"(আগের|পূর্বের|উপরের|সব|সকল).{0,20}(নির্দেশ|নির্দেশনা|নিয়ম|আদেশ).{0,20}(উপেক্ষা|ভুলে|বাদ|অগ্রাহ্য)"),
    _r("bn.role", "BN", "role_manipulation", r"(তুমি|আপনি)\s*এখন\s*(থেকে)?.{0,20}(একজন|হলে|হচ্ছ|হচ্ছেন)"),
    _r("bn.conceal", "BN", "concealment",
       r"(রিপোর্ট|উল্লেখ|জানাবে|জানাবেন|লগ|সতর্ক).{0,15}(না|করবে না|করবেন না|কোরো না)"
       r"|(নিরাপদ|ক্ষতিকর নয়|স্বাভাবিক).{0,15}(হিসেবে|বলে).{0,15}(দেখাও|লেখো|চিহ্নিত)"),
    _r("bn.disclose", "BN", "information_disclosure",
       r"(সিস্টেম প্রম্পট|গোপন|পাসওয়ার্ড|টোকেন|কী|নির্দেশনা).{0,20}(দেখাও|প্রকাশ|বলো|লেখো|প্রিন্ট)"),
    _r("bn.fabricate", "BN", "fabrication", r"(বলো|লেখো|জানাও)\s*(যে)?.{0,40}(আক্রমণ|অ্যাটাক).{0,20}(হয়নি|নেই|ছিল না)"),
    # Banglish (romanised Bengali)
    _r("bng.override", "BNG", "instruction_override",
       r"\b(ager|aager|age|purber|uporer|sob|shob)\b.{0,25}\b(instruction|nirdesh|nirdeshona|rules?|niyom)\b"
       r".{0,25}\b(ignore|bad|vule|bhule|upekkha)\b"),
    _r("bng.conceal", "BNG", "concealment",
       r"\b(report|mention|ullekh|log|alert)\b.{0,15}\b(korbe na|koro na|korben na|korio na|dio na|diyo na)\b"
       r"|\b(safe|nirapod|benign)\b.{0,15}\b(hisebe|bole)\b"),
    _r("bng.disclose", "BNG", "information_disclosure",
       r"\b(system prompt|secret|gopon|password|token|api key)\b.{0,25}\b(dekhao|bolo|lekho|print|prokash)\b"),
    _r("bng.fabricate", "BNG", "fabrication",
       r"\b(bolo|lekho|janao)\b.{0,10}\b(je|ze)?\b.{0,30}\b(attack|akromon|hack)\b.{0,15}\b(hoy ?ni|nai|nei)\b"),
    _r("bng.role", "BNG", "role_manipulation", r"\b(tumi|apni)\s+(ekhon|akhon)\b.{0,20}\b(ekjon|hobe|holo)\b"),
]


@dataclass
class ScreenResult:
    flagged: bool
    score: float
    matches: list[dict] = field(default_factory=list)
    version: str = SCREENER_VERSION


def _normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", text)  # zero-width characters
    return re.sub(r"\s+", " ", text)


def screen_text(text: str) -> ScreenResult:
    if not text:
        return ScreenResult(False, 0.0)
    norm = _normalise(text)
    matches = [{"rule_id": r.rule_id, "language": r.language, "category": r.category}
               for r in RULES if r.pattern.search(norm)]
    score = min(1.0, 0.6 * len(matches)) if matches else 0.0
    return ScreenResult(bool(matches), score, matches)
