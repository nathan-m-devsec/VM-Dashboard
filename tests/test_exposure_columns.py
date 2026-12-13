"""Exposure: Rapid7's risk score must not run left over the counts beside it
("7,8,515,824"). A 122px column holding a 72px bar leaves about 32px for a
seven-digit number. Measured in the browser at 1280: the old layout overflowed
on all 250 rows shown, the fixed one on none of 1,264."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "app/templates/vm/exposure.html").read_text(encoding="utf-8")
CSS = (ROOT / "app/static/look.css").read_text(encoding="utf-8")

PADDING = 10        # .look-next table.vt td: 10px on the right
GAP = 8             # .riskcell gap
DIGIT = 8.2         # a tabular digit or comma at 13.5px, generously


def _width(key):
    return int(re.search(rf'data-key="{key}"[^>]*?style="width:(\d+)px"', PAGE).group(1))


def test_risk_has_room_for_a_seven_digit_score_beside_its_bar():
    track = int(re.search(r"\.look-next \.risktrack \{ width:(\d+)px", CSS).group(1))
    room = _width("risk_score") - PADDING - GAP - track
    assert room >= len("9,999,999") * DIGIT, room   # the highest today is 3,515,824


def test_the_counts_have_room_for_three_four_digit_numbers():
    # "3,542 / 3,740 / 7,018", the widest live today, measured 133px.
    assert _width("critical_vulns") - PADDING >= 140


def test_host_keeps_its_room_at_1280():
    # The fixed columns total what they did before, so Host is not squeezed.
    fixed = [int(w) for w in re.findall(r'<th[^>]*style="width:(\d+)px"', PAGE[PAGE.index('id="tbl"'):PAGE.index("</thead>")])]
    assert len(fixed) == 6 and sum(fixed) <= 726, (fixed, sum(fixed))
