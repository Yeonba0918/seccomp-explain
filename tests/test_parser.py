import unittest

from seccomp_explain.explain import explain_profile
from seccomp_explain.parser import parse_seccomp_tools_disasm


SAMPLE_ORW = """
 line  CODE  JT   JF      K
=================================
 0000: 0x20 0x00 0x00 0x00000004  A = arch
 0001: 0x15 0x00 0x08 0xc000003e  if (A != ARCH_X86_64) goto 0010
 0002: 0x20 0x00 0x00 0x00000000  A = sys_number
 0003: 0x15 0x05 0x00 0x00000000  if (A == read) goto 0009
 0004: 0x15 0x04 0x00 0x00000001  if (A == write) goto 0009
 0005: 0x15 0x03 0x00 0x00000101  if (A == openat) goto 0009
 0006: 0x15 0x02 0x00 0x00000003  if (A == close) goto 0009
 0007: 0x15 0x01 0x00 0x0000003c  if (A == exit) goto 0009
 0008: 0x06 0x00 0x00 0x00000000  return KILL
 0009: 0x06 0x00 0x00 0x7fff0000  return ALLOW
 0010: 0x06 0x00 0x00 0x00000000  return KILL
"""


SAMPLE_EXEC = """
 0000: 0x20 0x00 0x00 0x00000000  A = sys_number
 0001: 0x15 0x00 0x01 0x0000003b  if (A != execve) goto 0003
 0002: 0x06 0x00 0x00 0x7fff0000  return ALLOW
 0003: 0x06 0x00 0x00 0x00000000  return KILL
"""


SAMPLE_DENYLIST = """
 0000: 0x20 0x00 0x00 0x00000000  A = sys_number
 0001: 0x15 0x01 0x00 0x0000003b  if (A == execve) goto 0003
 0002: 0x06 0x00 0x00 0x7fff0000  return ALLOW
 0003: 0x06 0x00 0x00 0x00000000  return KILL
"""


class ParserTests(unittest.TestCase):
    def test_parse_orw_allowlist(self) -> None:
        profile = parse_seccomp_tools_disasm(SAMPLE_ORW)

        self.assertEqual(profile.arch, "ARCH_X86_64")
        self.assertEqual(profile.default_action, "KILL")
        self.assertEqual(profile.action_for("read"), "ALLOW")
        self.assertEqual(profile.action_for("openat"), "ALLOW")
        self.assertEqual(profile.action_for("execve"), "KILL")

    def test_explain_orw(self) -> None:
        explanation = explain_profile(parse_seccomp_tools_disasm(SAMPLE_ORW))
        titles = {finding.title for finding in explanation.findings}

        self.assertIn("ORW path is available", titles)
        self.assertIn("exec is blocked or unknown", titles)

    def test_not_equal_fallthrough_action(self) -> None:
        profile = parse_seccomp_tools_disasm(SAMPLE_EXEC)

        self.assertEqual(profile.default_action, "KILL")
        self.assertEqual(profile.action_for("execve"), "ALLOW")
        self.assertEqual(profile.allowed, ["execve"])

    def test_denylist_default_allow(self) -> None:
        profile = parse_seccomp_tools_disasm(SAMPLE_DENYLIST)

        self.assertEqual(profile.default_action, "ALLOW")
        self.assertEqual(profile.action_for("execve"), "KILL")
        self.assertEqual(profile.action_for("openat"), "ALLOW")


if __name__ == "__main__":
    unittest.main()
