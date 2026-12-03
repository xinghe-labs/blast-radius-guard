"""INCIDENTS.md 事故台账自检器（scripts/incident_audit.py）的单元测试。

这些用例守的是「台账不会悄悄退化」：字段缺失、链接断掉、同一事故被重复
计数、规则码写错，都应该在 CI 里报出来，而不是等读者发现。
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import incident_audit as audit  # noqa: E402


def write_tmp(tmpdir, body):
    p = Path(tmpdir) / "INCIDENTS.md"
    p.write_text(body, encoding="utf-8")
    return p


HEAD = "# 台账\n\n## 第一轮\n\n"

GOOD = """#### 1. 示例事故
- **日期**：2026-01-01
- **来源**：https://github.com/a/b/issues/1
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/2026/https://github.com/a/b/issues/1
- **命令形态**：`rm -rf ./build`
- **建议动作**：warn(H9)
"""


class ParseTests(unittest.TestCase):
    def test_indented_sub_bullets_belong_to_source(self):
        """来源写成缩进子条目时，链接也要被收集到（曾经漏收导致误报）。"""
        body = HEAD + """#### 1. 示例
- **来源**：
  - 甲：https://github.com/a/b/issues/1
  - 乙：https://example.com/post
- **命令形态**：未提供
"""
        entries = audit.parse(write_tmp(self._tmp(), body))
        self.assertEqual(len(entries), 1)
        self.assertEqual(len(entries[0].urls()), 2)

    def _tmp(self):
        import tempfile

        d = tempfile.mkdtemp()
        self.addCleanup(lambda: None)
        return d

    def test_non_numbered_section_is_not_an_entry(self):
        body = HEAD + "#### 第五轮结论\n- 没有编号，不是事故\n"
        self.assertEqual(audit.parse(write_tmp(self._tmp(), body)), [])

    def test_fenced_template_is_ignored(self):
        body = HEAD + GOOD + "\n```markdown\n#### 99. 模板\n- **来源**：<链接>\n```\n"
        entries = audit.parse(write_tmp(self._tmp(), body))
        self.assertEqual([e.number for e in entries], [1])


class AuditTests(unittest.TestCase):
    def run_audit(self, body, rules=None):
        entries = audit.parse(write_tmp(self._tmpdir(), body))
        if rules is None:
            rules = set([9])  # noqa: C405
        return audit.audit(entries, rules)

    def _tmpdir(self):
        import tempfile

        return tempfile.mkdtemp()

    def test_good_entry_has_no_issues(self):
        self.assertEqual(self.run_audit(HEAD + GOOD), [])

    def test_missing_tier_and_snapshot_are_errors(self):
        body = HEAD + """#### 1. 示例
- **来源**：https://github.com/a/b/issues/1
- **命令形态**：`rm -rf ./build`
"""
        msgs = [m for _, m in self.run_audit(body)]
        self.assertTrue(any("来源分层" in m for m in msgs))
        self.assertTrue(any("归档快照" in m for m in msgs))

    def test_missing_command_is_error_unless_explicitly_absent(self):
        body = HEAD + """#### 1. 示例
- **来源**：https://github.com/a/b/issues/1
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/2026/x
"""
        self.assertTrue(any("命令形态" in m for _, m in self.run_audit(body)))

        ok = body + "- **命令形态**：未提供（原帖没贴命令）\n"
        self.assertEqual(self.run_audit(ok), [])

    def test_same_url_twice_is_a_duplicate_warning(self):
        body = HEAD + GOOD + GOOD.replace("#### 1. 示例事故", "#### 2. 同一来源的另一条")
        issues = self.run_audit(body)
        self.assertTrue(any(lvl == "warn" and "同一来源" in m for lvl, m in issues))

    def test_duplicate_number_is_error(self):
        body = HEAD + GOOD + GOOD.replace("示例事故", "重号")
        self.assertTrue(any("编号" in m for _, m in self.run_audit(body)))

    def test_unknown_rule_code_is_error(self):
        issues = self.run_audit(HEAD + GOOD.replace("#### 1. 示例事故", "#### [✅ 已入规则 H9] 1. 示例事故"), rules=set([1]))  # noqa: C405
        self.assertTrue(any("规则码" in m for _, m in issues))

    def test_rejected_entry_needs_reason(self):
        body = HEAD + """#### [❌ 不采纳] 1. 不采纳的例子
- **来源**：https://github.com/a/b/issues/1
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/2026/x
- **命令形态**：未提供
"""
        self.assertTrue(any("不采纳" in m for _, m in self.run_audit(body)))


class TierTests(unittest.TestCase):
    def test_suggest_tier_prefers_primary(self):
        self.assertEqual(audit.suggest_tier(["https://github.com/a/b/issues/1"]), "一手")
        self.assertEqual(
            audit.suggest_tier(["https://github.com/a/b/issues/1", "https://stupidllm.com/x"]),
            "一手+二手",
        )

    def test_suggest_tier_unknown_host_is_pending(self):
        self.assertEqual(audit.suggest_tier(["https://no-such-host.invalid/x"]), "待定")


class RealLedgerTests(unittest.TestCase):
    """真实台账必须保持 0 error —— 这条是 CI 的主守门。"""

    def test_repo_incidents_has_no_errors(self):
        doc = ROOT / "INCIDENTS.md"
        if not doc.exists():
            self.skipTest("没有 INCIDENTS.md")
        entries = audit.parse(doc)
        self.assertGreater(len(entries), 40, "台账条目数异常少，检查解析")
        rules = set()
        for f in (ROOT / "scripts" / "delete_guard" / "rules").glob("*.py"):
            for line in f.read_text(encoding="utf-8").splitlines():
                rules.update(int(x) for x in audit.RULE_RE.findall(line))
        errors = [m for lvl, m in audit.audit(entries, rules) if lvl == "error"]
        self.assertEqual(errors, [], "台账自检出现 error：\n" + "\n".join(errors[:10]))


if __name__ == "__main__":
    unittest.main()
