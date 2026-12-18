"""The gateway's startup hint must name settings that the code really reads."""

import re
import unittest
from pathlib import Path

from mellyn.credentials import DIGEST_ENV, PEPPER_ENV


class TestApprovalHint(unittest.TestCase):
    def test_hint_names_the_real_settings(self) -> None:
        source = (Path(__file__).resolve().parents[1] / "src" / "mellyn" / "mcp_gateway.py").read_text(encoding="utf-8")
        hint = re.search(r'"Hint: configure .*?to enable approvals\.",', source, re.DOTALL)
        assert hint is not None
        named = set(re.findall(r"MELLYN_[A-Z0-9_]+", hint.group(0)))
        self.assertEqual(named, {PEPPER_ENV, DIGEST_ENV["approver"]})


if __name__ == "__main__":
    unittest.main()
