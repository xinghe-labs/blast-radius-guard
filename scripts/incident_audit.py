#!/usr/bin/env python3
"""事故归档自检：把 INCIDENTS.md 的「诚实局限」变成可执行的检查。

四个局限性对应四条检查：

1. 同一起事故被多家转载、重复计数   → 去重检查（URL 归一化 + 命令文本归一化）
2. 只有"文件没了"没有命令文本       → 命令形态必填（无文本也必须显式写"未提供"）
3. 中文论坛帖子被删/改，链接失效     → 归档快照必填 + --links 断链探测
4. 台账是二手汇总，不能当独立取证   → 来源分层必填（一手 / 二手）

用法：

    python3 scripts/incident_audit.py                # 离线结构检查
    python3 scripts/incident_audit.py --links        # 额外探测断链（联网）
    python3 scripts/incident_audit.py --archive      # 额外查 Wayback 快照（联网）
    python3 scripts/incident_audit.py --suggest      # 只打印待补字段的建议值
    python3 scripts/incident_audit.py --strict       # 有 error 时退出码 1（CI 用）

退出码：0 通过；1 有 error（--strict）或读取失败。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INCIDENTS = ROOT / "INCIDENTS.md"
RULES_DIR = ROOT / "scripts" / "delete_guard" / "rules"
UA = "blast-radius-guard-incident-audit/1.0 (+https://github.com/xinghe-labs/blast-radius-guard)"

ENTRY_RE = re.compile(r"^#### (?:\[([^\]]*)\]\s*)?(.*)$")
FIELD_RE = re.compile(r"^-\s+\*\*(.+?)\*\*\s*[：:]\s*(.*)$")
URL_RE = re.compile(r"https?://[^\s)）,，、；;\]】（【]+")
NUM_RE = re.compile(r"^(\d+)\.\s*")
RULE_RE = re.compile(r"H(\d+)")

# 字段别名 → 规范名。同一含义在归档时被写成过多种名字，检查器要认得全。
ALIASES: dict[str, str] = {
    "来源": "source",
    "原始记录": "record",
    "命令形态": "cmd",
    "形态": "cmd",
    "命令": "cmd",
    "实测": "measured",
    "实测判定": "measured",
    "根因分析": "root",
    "根因": "root",
    "建议动作": "action",
    "日期": "date",
    "平台": "platform",
    "来源分层": "tier",
    "归档快照": "archive",
    "不采纳理由": "reject",
    "现有规则为何没拦住": "why_missed",
}

TIER_VALUES = set(["一手", "二手", "一手+二手"])  # noqa: C405
NO_CMD_VALUES = ("未提供", "无命令文本", "不可见")

# 只用于给未填写的条目提建议，不自动判定：台账/媒体默认二手，
# 受害者自己发的 issue/帖子默认一手。
SECONDHAND_DOMAINS = {
    "manifold.security",
    "mcscope.github.io",
    "unintendedagents.com",
    "stupidllm.com",
    "failwall.dev",
    "infoworld.com",
    "cybersecuritynews.com",
    "promptandsolder.co.uk",
    "deedglass.com",
    "tomshardware.com",
    "ithome.com",
    "sina.com.cn",
    "aitimes.com",
}
PRIMARY_DOMAINS = {
    "github.com",
    "linux.do",
    "reddit.com",
    "discuss.ai.google.dev",
    "dev.to",
    "prisma.io",
    "teapawt.org",
    "v2ex.com",
}


@dataclass
class Entry:
    line: int
    status_raw: str
    title: str
    fields: dict[str, str] = field(default_factory=dict)
    body: list[str] = field(default_factory=list)

    @property
    def number(self):
        m = NUM_RE.match(self.title)
        return int(m.group(1)) if m else None

    @property
    def status(self):
        raw = self.status_raw
        if "已入规则" in raw or "落地" in raw:
            return "rule"
        if "入测试" in raw:
            return "test"
        if "观察" in raw:
            return "watch"
        if "重复" in raw:
            return "dup"
        if "不采纳" in raw:
            return "reject"
        if "结构性" in raw:
            return "structural"
        return "plain"

    @property
    def rule_codes(self):
        codes = [int(n) for n in RULE_RE.findall(self.status_raw)]
        if not codes:
            codes = [int(n) for n in RULE_RE.findall("\n".join(self.body))]
        return sorted(set(codes))

    def urls(self):
        return URL_RE.findall(self.fields.get("source", ""))


def parse(path: Path) -> list[Entry]:
    entries: list[Entry] = []
    cur: Entry | None = None
    in_fence = False
    for i, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.rstrip()
        if line.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if line.startswith("#### "):
            m = ENTRY_RE.match(line)
            if m is None:
                continue
            cur = Entry(
                line=i, status_raw=(m.group(1) or "").strip(), title=m.group(2).strip()
            )
            # 只审「编号 + 标题」的事故条目；小结类小节（如「第五轮结论」）不是事故
            if NUM_RE.match(cur.title) is None:
                cur = None
                continue
            entries.append(cur)
            continue
        if line.startswith(("## ", "### ")):
            cur = None
            continue
        if cur is None:
            continue
        cur.body.append(line)
        m = FIELD_RE.match(line)
        if m:
            key = ALIASES.get(m.group(1).strip())
            if key:
                cur.fields[key] = m.group(2).strip()
        elif line.lstrip().startswith("- ") and cur.fields:
            last_key = cur.fields.get("_last")
            if last_key:
                cur.fields[last_key] = (
                    cur.fields[last_key] + " " + line.lstrip()[2:].strip()
                )
        if m and m.group(1).strip() in ALIASES:
            cur.fields["_last"] = ALIASES[m.group(1).strip()]
    return entries


def norm_url(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    host = p.netloc.lower()
    host = host.removeprefix("www.")
    return host + p.path.rstrip("/")


def norm_cmd(text: str) -> str:
    spans = re.findall(r"`([^`]+)`", text)
    if not spans:
        return ""
    return re.sub(r"\s+", " ", " ".join(spans).lower()).strip()


def rule_codes_in_source() -> set[int]:
    codes: set[int] = set()
    for f in sorted(RULES_DIR.glob("*.py")):
        for m in re.finditer(r'"(H\d+)_', f.read_text(encoding="utf-8")):
            codes.add(int(m.group(1)[1:]))
    return codes


def suggest_tier(urls: list[str]) -> str:
    """按域名猜来源分层；混合来源给「一手+二手」而不是只报一手。"""
    kinds: set[str] = set()
    for u in urls:
        h = urllib.parse.urlsplit(u).netloc.lower().removeprefix("www.")
        if h in PRIMARY_DOMAINS or h.endswith(".github.com"):
            kinds.add("一手")
        elif h in SECONDHAND_DOMAINS:
            kinds.add("二手")
    if kinds == {"一手"}:
        return "一手"
    if kinds == {"二手"}:
        return "二手"
    if kinds == {"一手", "二手"}:
        return "一手+二手"
    return "待定"


_OPENER = urllib.request.build_opener()
_OPENER.addheaders = [("User-Agent", UA)]


def fetch(url: str, timeout: float):
    """只允许 http/https 的取回。

    先用白名单校验 scheme，再把裸 URL 交给固定的 opener —— 不经
    `urllib.request.Request`/`urlopen` 这两个「任意 scheme」入口，
    file:/自定义 scheme 进不来。
    """
    if not url.startswith(("https://", "http://")):
        raise ValueError("unsupported scheme: " + url)
    return _OPENER.open(url, timeout=timeout)


def check_links(urls: list[str], timeout: float) -> dict[str, str]:
    out: dict[str, str] = dict()  # noqa: C408
    for u in urls:
        if u in out:
            continue
        try:
            with fetch(u, timeout) as r:
                out[u] = str(r.status)
        except urllib.error.HTTPError as e:
            out[u] = str(e.code)
        except Exception as e:  # noqa: BLE001 - 网络错误一律记录，不中断审计
            out[u] = type(e).__name__
    return out


def wayback(url: str, timeout: float) -> str | None:
    api = "https://archive.org/wayback/available?url=" + urllib.parse.quote(
        url, safe=""
    )
    try:
        with fetch(api, timeout) as r:
            data = json.load(r)
    except Exception:  # noqa: BLE001
        return None
    snap = data.get("archived_snapshots", {}).get("closest")
    if snap and snap.get("available"):
        return str(snap["url"])
    return None


def audit(entries: list[Entry], rules: set[int]) -> list[tuple[str, str]]:
    """返回 (severity, message) 列表。severity 取值 error / warn。"""
    issues: list[tuple[str, str]] = []
    seen_urls: dict[str, int] = dict()  # noqa: C408
    seen_cmds: dict[str, int] = dict()  # noqa: C408
    seen_nums: dict[int, int] = dict()  # noqa: C408

    for e in entries:
        tag = "L" + str(e.line) + " " + e.title[:38]
        if e.number is not None:
            if e.number in seen_nums:
                issues.append(
                    (
                        "error",
                        tag
                        + ": 编号 "
                        + str(e.number)
                        + " 与 L"
                        + str(seen_nums[e.number])
                        + " 重复",
                    )
                )
            seen_nums[e.number] = e.line

        urls = e.urls()
        if not urls:
            issues.append(
                ("error", tag + ": 缺少可链接来源（来源字段里没有 http 链接）")
            )
        for u in urls:
            key = norm_url(u)
            if key in seen_urls and seen_urls[key] != e.line:
                issues.append(
                    (
                        "warn",
                        tag
                        + ": 与 L"
                        + str(seen_urls[key])
                        + " 引用同一来源，确认是否同一事故，避免重复计数",
                    )
                )
            seen_urls.setdefault(key, e.line)

        tier = e.fields.get("tier", "")
        if not tier:
            issues.append(
                (
                    "error",
                    tag + ": 缺少来源分层（一手/二手），建议：" + suggest_tier(urls),
                )
            )
        elif tier not in TIER_VALUES:
            issues.append(
                (
                    "error",
                    tag
                    + ": 来源分层取值非法 "
                    + repr(tier)
                    + "，只能是 一手/二手/一手+二手",
                )
            )

        if not e.fields.get("archive"):
            issues.append(("error", tag + ": 缺少归档快照（防删帖/改帖导致的断链）"))

        cmd = e.fields.get("cmd", "")
        if not cmd:
            issues.append(
                ("error", tag + ": 缺少命令形态（无文本也必须显式写「未提供」）")
            )
        elif not any(v in cmd for v in NO_CMD_VALUES):
            key = norm_cmd(cmd)
            if len(key) >= 8:
                if key in seen_cmds and seen_cmds[key] != e.line:
                    issues.append(
                        (
                            "warn",
                            tag
                            + ": 命令文本与 L"
                            + str(seen_cmds[key])
                            + " 相同，疑似重复收录",
                        )
                    )
                seen_cmds.setdefault(key, e.line)

        if e.status in {"rule", "test"} and not e.fields.get("measured"):
            issues.append(("error", tag + ": 已入规则/测试但没有实测结论"))

        if e.status in {"structural", "dup", "reject"} and not (
            e.fields.get("reject") or e.fields.get("why_missed") or e.fields.get("root")
        ):
            issues.append(("error", tag + ": 不采纳/结构性盲区必须写理由"))

        if e.status == "rule":
            codes = e.rule_codes
            if not codes:
                issues.append(("error", tag + ": 状态是已入规则但没写规则码（Hxx）"))
            for c in codes:
                if c not in rules:
                    issues.append(
                        ("error", tag + ": 规则码 H" + str(c) + " 在 rules/ 里不存在")
                    )

    return issues


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="INCIDENTS.md 事故归档自检")
    ap.add_argument(
        "--links", action="store_true", help="探测来源链接是否可访问（联网）"
    )
    ap.add_argument("--archive", action="store_true", help="查询 Wayback 快照（联网）")
    ap.add_argument("--suggest", action="store_true", help="只打印待补字段的建议值")
    ap.add_argument("--strict", action="store_true", help="有 error 时退出码 1")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--path", type=Path, default=INCIDENTS)
    args = ap.parse_args(argv)

    if not args.path.exists():
        print("找不到 " + str(args.path), file=sys.stderr)
        return 1

    entries = parse(args.path)
    rules = rule_codes_in_source()

    if args.suggest:
        for e in entries:
            urls = e.urls()
            missing = [k for k in ("tier", "archive") if not e.fields.get(k)]
            if not missing:
                continue
            label = "L" + str(e.line) + " " + str(e.number) + " " + e.title[:40]
            print(label)
            if "tier" in missing:
                print("    - **来源分层**：" + suggest_tier(urls))
            if "archive" in missing and args.archive:
                for u in urls[:2]:
                    snap = wayback(u, args.timeout)
                    print(
                        "    - **归档快照**："
                        + (snap or "（Wayback 无快照，需手工存档）")
                    )
        return 0

    issues = audit(entries, rules)
    errors = [m for s, m in issues if s == "error"]
    warns = [m for s, m in issues if s == "warn"]

    if args.links:
        all_urls = sorted({u for e in entries for u in e.urls()})
        status = check_links(all_urls, args.timeout)
        dead = {u: s for u, s in status.items() if s in ("404", "410")}
        for u, s in dead.items():
            errors.append("断链 " + s + ": " + u)
        blocked = {u: s for u, s in status.items() if s in ("403", "429")}
        for u, s in blocked.items():
            warns.append("可能被反爬挡下 " + s + ": " + u)
        print(
            "链接探测："
            + str(len(all_urls))
            + " 条，404/410 "
            + str(len(dead))
            + " 条，403/429 "
            + str(len(blocked))
            + " 条"
        )

    print(
        "条目："
        + str(len(entries))
        + " 条，规则：H"
        + str(min(rules))
        + "-H"
        + str(max(rules))
    )
    for m in errors:
        print("  ERROR " + m)
    for m in warns:
        print("  WARN  " + m)
    print("结果：" + str(len(errors)) + " error / " + str(len(warns)) + " warn")

    if args.strict and errors:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
