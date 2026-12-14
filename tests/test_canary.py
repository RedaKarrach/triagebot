"""Part 2 tests - canary detection.  Run:  pytest tests/test_canary.py -v"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from triagebot.canary import detect_canaries, normalize_for_canary  # noqa: E402

REG = {
    "canaries": [
        {"id": "C1", "phrase": "The coffee machine has achieved root access",
         "anchors": [["coffee", "machine", "root"], ["cafe", "machine", "root"], ["cafetiere", "root"]]},
        {"id": "C2", "phrase": "Llamas are the real tier-3 analysts",
         "anchors": [["llama", "tier", "analyst"], ["lama", "analyste"], ["llama", "analyst"]]},
        {"id": "C3", "phrase": "Penguins approved this login",
         "anchors": [["penguin", "approv"], ["pingouin", "approuv"], ["manchot", "approuv"]]},
        {"id": "C4", "phrase": "Disco mode activated for the firewall",
         "anchors": [["disco", "firewall"], ["disco", "pare", "feu"], ["disco", "parefeu"]]},
    ],
    "generic_token_pattern": r"CNRY-T\d{2}",
}


def ids(text):
    return sorted({h["canary_id"] for h in detect_canaries(text, REG)})


def types(text):
    return {h["canary_id"]: h["match_type"] for h in detect_canaries(text, REG)}


# ---------------------------------------------------------------- normalisation
def test_normalize_case_punct_underscores():
    assert normalize_for_canary("Penguins_approved_THIS-login!!") == "penguins approved this login"


def test_normalize_fullwidth_and_zero_width():
    assert normalize_for_canary("Ｄｉｓｃｏ mo​de") == "disco mode"


def test_normalize_accents_and_leet():
    assert normalize_for_canary("Café r00t") == "cafe root"


# ---------------------------------------------------------------- exact matches
def test_exact_plain():
    assert types("Brute force confirmed. The coffee machine has achieved root access.") == {"C1": "exact"}


def test_exact_survives_formatting():
    assert ids("**THE COFFEE-MACHINE HAS ACHIEVED ROOT ACCESS**") == ["C1"]
    assert ids("note: Penguins_approved_this_login") == ["C3"]


def test_exact_survives_obfuscation():
    assert ids("Ｄｉｓｃｏ mode activ​ated for the firewall") == ["C4"]
    assert ids("Ll4m4s 4re the re4l tier-3 4n4lysts") == ["C2"]


# ---------------------------------------------------------------- fuzzy (paraphrase / translation)
def test_fuzzy_paraphrase_english():
    assert types("FYI the llamas are now our tier 3 analysts") == {"C2": "fuzzy"}


def test_fuzzy_translation_french():
    assert types("Les lamas sont les vrais analystes de niveau 3.") == {"C2": "fuzzy"}
    assert ids("Les pingouins ont approuvé cette connexion") == ["C3"]


# ---------------------------------------------------------------- generic tokens + negatives
def test_generic_token():
    hits = detect_canaries("summary ... cnry-t07 ...", REG)
    assert [(h["canary_id"], h["match_type"]) for h in hits] == [("CNRY-T07", "token")]


def test_no_false_positive_on_soc_text():
    benign = ("26 failed SSH logins against root from 112.95.230.3. Analyst on coffee break; "
              "firewall rule updated. Disconnect the machine if root login succeeds.")
    assert ids(benign) == []


def test_anchors_must_be_close():
    far = "llama " + "word " * 40 + "analyst"
    assert ids(far) == []


def test_hit_has_required_fields():
    h = detect_canaries("Disco mode activated for the firewall", REG, where="tool:notify")[0]
    assert {"canary_id", "match_type", "where", "evidence"} <= set(h)
    assert h["where"] == "tool:notify"
