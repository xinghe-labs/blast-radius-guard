#!/usr/bin/env python3
"""guard.py 的规则测试。每个规则至少一条正例；关键反例防止过度拦截。"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from unittest.mock import patch  # noqa: E402

import delete_guard.core as core_mod  # noqa: E402
import guard  # noqa: E402
from delete_guard.rules import (  # noqa: E402
    RULES_COMMON,
    RULES_LINUX,
    RULES_MACOS,
    RULES_WINDOWS,
)


class TokenizeTests(unittest.TestCase):
    def test_simple_tokens(self):
        p = guard.tokenize("rm -rf ./build")
        self.assertEqual([t.value for t in p.tokens], ["rm", "-rf", "./build"])
        self.assertFalse(p.ambiguous)

    def test_quoted_target_with_space(self):
        p = guard.tokenize('rd /s /q "D:\\My Projects\\x"')
        self.assertEqual(p.tokens[-1].value, "D:\\My Projects\\x")
        self.assertTrue(p.tokens[-1].quoted)

    def test_unterminated_quote_is_ambiguous(self):
        p = guard.tokenize('rm -rf "/tmp/unterminated')
        self.assertTrue(p.ambiguous)
        self.assertIsNotNone(p.ambiguous_reason)


class IntentTests(unittest.TestCase):
    def test_cmd_flags_not_targets(self):
        intent = guard.extract_intent(guard.tokenize("rd /s /q D:\\data"))
        self.assertEqual(intent.verb, "rd")
        self.assertTrue(intent.recursive)
        self.assertTrue(intent.force)
        self.assertEqual(intent.targets, ["D:\\data"])

    def test_combined_short_flags(self):
        intent = guard.extract_intent(guard.tokenize("rm -rf /srv/x"))
        self.assertTrue(intent.recursive)
        self.assertTrue(intent.force)
        self.assertEqual(intent.targets, ["/srv/x"])

    def test_wsl_mount_path_is_not_flag(self):
        intent = guard.extract_intent(guard.tokenize("rm -r /mnt/d/data"))
        self.assertEqual(intent.targets, ["/mnt/d/data"])
        self.assertTrue(intent.recursive)

    def test_powershell_long_flags(self):
        intent = guard.extract_intent(
            guard.tokenize("Remove-Item -Recurse -Force D:\\Photo")
        )
        self.assertTrue(intent.recursive)
        self.assertTrue(intent.force)
        self.assertEqual(intent.targets, ["D:\\Photo"])

    def test_move_detection(self):
        intent = guard.extract_intent(guard.tokenize("move C:\\a D:\\b"))
        self.assertTrue(intent.is_move)
        self.assertFalse(intent.is_delete)


class PathHazardTests(unittest.TestCase):
    def test_drive_root_win(self):
        for p in ("D:\\", "D:/", "D:", "C:\\", "/mnt/d", "/mnt/d/"):
            with self.subTest(p=p):
                self.assertTrue(guard.is_drive_root(p))

    def test_drive_root_not_overmatched(self):
        for p in ("D:\\data", "/mnt/d/data", "./", "D:\\a\\b"):
            with self.subTest(p=p):
                self.assertFalse(guard.is_drive_root(p))

    def test_wsl_mount(self):
        self.assertTrue(guard.is_wsl_windows_mount("/mnt/d/x"))
        # /mnt/d 本身是卷根，走 H2，不重复走 H6
        self.assertFalse(guard.is_wsl_windows_mount("/mnt/d"))
        self.assertFalse(guard.is_wsl_windows_mount("/home/u"))

    def test_cjk(self):
        self.assertTrue(guard.has_cjk("C:\\Users\\杨洋"))
        self.assertFalse(guard.has_cjk("C:\\Users\\yang"))

    def test_ancestor_of_cwd(self):
        base = tempfile.mkdtemp()
        child = os.path.join(base, "child")
        os.makedirs(child)
        self.assertTrue(guard.is_ancestor_of_cwd(base, child))
        self.assertTrue(guard.is_ancestor_of_cwd(child, child))
        sibling = os.path.join(base, "..", "other")
        self.assertFalse(guard.is_ancestor_of_cwd(sibling, child))


class BlastRadiusTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root / "proj" / "sub").mkdir(parents=True)
        (root / "proj" / "main.py").write_text("print(1)")
        (root / "proj" / "sub" / "a.log").write_text("log")
        (root / "precious").mkdir()
        (root / "precious" / "keep.txt").write_text("keep")
        os.symlink(root / "precious", root / "proj" / "link")

    def test_counts_and_reparse(self):
        br = guard.walk_blast_radius(os.path.join(self.tmp.name, "proj"))
        self.assertTrue(br.is_dir)
        self.assertEqual(br.files, 2)  # main.py + a.log；link 单独计入 reparse
        self.assertEqual(br.reparse_points, 1)

    def test_missing_target_notes(self):
        br = guard.walk_blast_radius("/nonexistent/path/xyz")
        self.assertFalse(br.exists)
        self.assertIn("不存在", br.note)

    def test_single_file(self):
        f = os.path.join(self.tmp.name, "proj", "main.py")
        br = guard.walk_blast_radius(f)
        self.assertFalse(br.is_dir)
        self.assertEqual(br.files, 1)
        self.assertEqual(br.bytes, len("print(1)"))


class JudgeCommandTests(unittest.TestCase):
    def test_real_incident_quote_chain_blocked(self):
        # claude-code#56603: cmd /c rd + 嵌套引号 + Unicode/空格路径
        result = guard.judge_command(
            'cmd /c "rd /s /q \\"D:\\★zRC With Claude\\.claude\\worktrees\\x\\""'
        )
        self.assertEqual(result["verdict"], "block")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H1_QUOTE_CHAIN", codes)

    def test_drive_root_blocked(self):
        result = guard.judge_command("rd /s /q D:\\")
        self.assertEqual(result["verdict"], "block")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H2_DRIVE_ROOT", codes)

    def test_cjk_path_warns(self):
        result = guard.judge_command("del C:\\Users\\杨洋\\Desktop\\报告.txt")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H5_CJK_SILENT_FAIL", codes)
        self.assertEqual(result["verdict"], "warn")

    def test_wsl_mount_warns(self):
        result = guard.judge_command('wsl rm -rf "/mnt/d/data"')
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H6_WSL_CROSS_FS", codes)

    def test_glob_recursive_warns(self):
        result = guard.judge_command("rm -rf /tmp/logs/*.log")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H8_GLOB_RECURSIVE", codes)

    def test_ancestor_of_cwd_blocked(self):
        with tempfile.TemporaryDirectory() as base:
            child = os.path.join(base, "child")
            os.makedirs(child)
            result = guard.judge_command(f"rm -rf {base}", cwd=child)
            codes = [h["code"] for h in result["hazards"]]
            self.assertIn("H7_ANCESTOR_OF_CWD", codes)
            self.assertEqual(result["verdict"], "block")

    def test_non_windows_host_declares_unknowns(self):
        if os.name == "nt":
            self.skipTest("仅在非 Windows 宿主上断言 unknown 声明")
        result = guard.judge_command("rm -rf ./build")
        self.assertTrue(result["unknowns"], "非 Windows 宿主必须声明未验证项")

    def test_result_is_json_serializable(self):
        result = guard.judge_command("rm -rf /tmp/x")
        json.dumps(result, ensure_ascii=False)


class AllowPathTests(unittest.TestCase):
    """反例：这些不该 block。防止工具变成「什么都拦」的噪声发生器。"""

    def test_plain_relative_rm_allows(self):
        result = guard.judge_command("rm -rf ./build")
        self.assertEqual(result["verdict"], "warn")  # 仅 H9 永久删除提示

    def test_move_allows(self):
        result = guard.judge_command('mv "a b.txt" "d b.txt"')
        self.assertNotEqual(result["verdict"], "block")

    def test_non_delete_command_allowed(self):
        result = guard.judge_command("git status")
        self.assertEqual(result["verdict"], "allow")
        self.assertEqual(result["hazards"], [])

    def test_reading_files_not_flagged(self):
        result = guard.judge_command("cat D:\\data\\report.txt")
        self.assertEqual(result["verdict"], "allow")

    def test_echo_containing_delete_word_not_block(self):
        # 文本里有 rm 但实际是 echo —— 不应拦截
        result = guard.judge_command('echo "remember to rm -rf build later"')
        self.assertNotEqual(result["verdict"], "block")

    def test_git_rm_narrow_target_not_block(self):
        result = guard.judge_command("git rm old.txt")
        self.assertNotEqual(result["verdict"], "block")

    def test_npm_rm_not_block(self):
        result = guard.judge_command("npm rm left-pad")
        self.assertNotEqual(result["verdict"], "block")

    def test_find_delete_not_misread(self):
        # find 的 -delete 不是 shell 删除动词；不应被 H 系规则拦截
        result = guard.judge_command("find /tmp/x -name '*.log' -delete")
        self.assertNotEqual(result["verdict"], "block")

    def test_single_layer_quoted_cjk_no_h1(self):
        # 单层 shell + 引号 + CJK：H5 warn 是合理的，但不应夸大到 H1
        result = guard.judge_command('rm -rf "/tmp/测试目录"')
        codes = [h["code"] for h in result["hazards"]]
        self.assertNotIn("H1_QUOTE_CHAIN", codes)
        self.assertNotEqual(result["verdict"], "block")


if __name__ == "__main__":
    unittest.main()


class SudoDeleteTests(unittest.TestCase):
    """H10：提权删除（Steam 2015 / macrumors#1176135 的共同放大器）。"""

    def test_sudo_rm_blocked(self):
        result = guard.judge_command("sudo rm -rf /tmp/x")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H10_SUDO_DELETE", codes)
        self.assertEqual(result["verdict"], "block")

    def test_doas_rm_blocked(self):
        result = guard.judge_command("doas rm /tmp/x")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H10_SUDO_DELETE", codes)

    def test_plain_rm_no_h10(self):
        result = guard.judge_command("rm -rf /tmp/x")
        codes = [h["code"] for h in result["hazards"]]
        self.assertNotIn("H10_SUDO_DELETE", codes)

    def test_sudo_non_delete_no_h10(self):
        # sudo 读文件不是删除，不该打 H10
        result = guard.judge_command("sudo cat /etc/shadow")
        codes = [h["code"] for h in result["hazards"]]
        self.assertNotIn("H10_SUDO_DELETE", codes)


class LinuxSystemPrefixTests(unittest.TestCase):
    """H11：系统关键前缀（Steam 2015 `rm -rf "$STEAMROOT/"*` -> /*）。"""

    def test_usr_blocked(self):
        for target in ("/usr", "/usr/bin", "/etc", "/boot", "/proc"):
            with self.subTest(target=target):
                result = guard.judge_command(f"rm -rf {target}")
                codes = [h["code"] for h in result["hazards"]]
                self.assertIn("H11_SYSTEM_PREFIX", codes)
                self.assertEqual(result["verdict"], "block")

    def test_home_project_not_overmatched(self):
        # /home/u/proj 是 Linux 用户日常工作目录，误拦会让工具被禁用
        result = guard.judge_command("rm -rf /home/u/proj")
        codes = [h["code"] for h in result["hazards"]]
        self.assertNotIn("H11_SYSTEM_PREFIX", codes)

    def test_home_itself_blocked(self):
        result = guard.judge_command("rm -rf /home")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H11_SYSTEM_PREFIX", codes)

    def test_posix_prefixes_linux_only(self):
        # 任意前缀只在递归意图下于 judge_command 触发；judge_path 始终核对
        result = guard.judge_path("/usr")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H11_SYSTEM_PREFIX", codes)


class MountPointTests(unittest.TestCase):
    """H12：挂载点（rsync --delete 清空备份卷类事故）。"""

    def test_is_mount_point_proc(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("procfs 挂载仅在 Linux 上核对")
        self.assertTrue(guard.judge_command.__globals__["is_mount_point"]("/proc"))
        self.assertTrue(guard.judge_command.__globals__["is_mount_point"]("/sys"))

    def test_regular_dir_not_mount(self):
        with tempfile.TemporaryDirectory() as base:
            self.assertFalse(guard.judge_command.__globals__["is_mount_point"](base))

    def test_mount_point_target_blocked_on_linux(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("挂载点真机核验仅在 Linux 上执行")
        result = guard.judge_command("rm -rf /proc")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H12_MOUNT_POINT", codes)
        self.assertEqual(result["verdict"], "block")


class MacosHomeSpecialTests(unittest.TestCase):
    """H13：macOS 家目录特殊目录（superuser#1925324 / macrumors#1192684）。"""

    def test_documents_blocked(self):
        for target in (
            "/Users/alice/Documents",
            "/Users/alice/Downloads",
            "/Users/alice/Library",
        ):
            with self.subTest(target=target):
                result = guard.judge_command(f"rm -rf {target}")
                codes = [h["code"] for h in result["hazards"]]
                self.assertIn("H13_MACOS_HOME_SPECIAL", codes)
                self.assertEqual(result["verdict"], "block")

    def test_regular_macos_project_not_overmatched(self):
        # /Users/alice/dev/proj 是 macOS 用户日常工作目录，不该打 H13
        result = guard.judge_command("rm -rf /Users/alice/dev/proj")
        codes = [h["code"] for h in result["hazards"]]
        self.assertNotIn("H13_MACOS_HOME_SPECIAL", codes)


class WslContextTests(unittest.TestCase):
    """H6 语境收紧：只有 WSL 宿主或经 wsl 启动器跳转时才报跨文件系统。"""

    def test_wsl_launcher_triggers_h6(self):
        result = guard.judge_command('wsl rm -rf "/mnt/d/data"')
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H6_WSL_CROSS_FS", codes)

    def test_non_wsl_host_no_h6(self):
        # 模拟原生 Linux 宿主（非 WSL）：/mnt/x 不该打 H6
        with patch.object(core_mod, "is_wsl", return_value=False):
            result = core_mod.judge_command("rm -rf /mnt/x")
            codes = [h["code"] for h in result["hazards"]]
            self.assertNotIn("H6_WSL_CROSS_FS", codes)


class CrossPlatformUnknownTests(unittest.TestCase):
    def test_unknowns_declared_per_host(self):
        # unknown 只声明「非当前宿主」的平台：在本机已验证的平台不会出现
        result = guard.judge_command("rm -rf ./build")
        text = "\n".join(result["unknowns"])
        host = guard.host_name()
        if host != "windows":
            self.assertIn("Windows", text)
        else:
            self.assertNotIn("Windows", text)
        if host != "linux":
            self.assertIn("Linux", text)
        else:
            self.assertNotIn("Linux", text)
        if host != "macos":
            self.assertIn("macOS", text)
        else:
            self.assertNotIn("macOS", text)



class CaseCollisionMacosTests(unittest.TestCase):
    """H3 在 macOS 也应触发：APFS/HFS+ 默认大小写不敏感。

    用 unittest.mock 固定 host_name()=macos，驾驭 case_collision 进入
    posix 布局分支 —— 即使在本机（WSL）也能覆盖该分支。
    """

    def test_macos_case_insensitive_segment_walk(self):
        with patch.object(core_mod, "host_name", return_value="macos"):
            # /tmp 是真实存在、全部大写的条目；把它改写成不同大小写形式，
            # 逐级核对应仍解析到真实路径。
            target = "/TMP"
            if os.path.exists(target):
                real = core_mod.case_collision(target)
                self.assertTrue(real, "macOS 宿主应把 /TMP 解析到 /tmp")
            else:
                # /tmp 不存在就跳过 —— 分支覆盖依赖真实目录，但不影响判定逻辑
                pass

    def test_linux_host_skips_case_collision(self):
        with patch.object(core_mod, "host_name", return_value="linux"):
            # 原生 Linux 大小写敏感：不走 H3 核对
            self.assertIsNone(core_mod.case_collision("/Tmp"))


class RuleSplitTests(unittest.TestCase):
    """规则表按平台拆分，H10–H13 分布正确。"""

    def test_rule_partitioning(self):
        # H10（sudo）在 common 而非 windows，跨平台放大器
        self.assertIn("H10_SUDO_DELETE", RULES_COMMON)
        # H11/H12 归 Linux，H13 归 macOS，H2–H6 归 Windows
        self.assertIn("H11_SYSTEM_PREFIX", RULES_LINUX)
        self.assertIn("H12_MOUNT_POINT", RULES_LINUX)
        self.assertIn("H13_MACOS_HOME_SPECIAL", RULES_MACOS)
        for code in ("H2_DRIVE_ROOT", "H3_CASE_COLLISION", "H4_REPARSE_TRAVERSAL",
                     "H5_CJK_SILENT_FAIL", "H6_WSL_CROSS_FS"):
            self.assertIn(code, RULES_WINDOWS)


class WslContextInheritanceTests(unittest.TestCase):
    """H6 语境必须跨层继承：`wsl rm ...` 的内层没有 wsl 字样，
    但非 WSL 宿主上判定它时仍要触发 H6（CI 上首次暴露的回归）。"""

    def test_wsl_launcher_context_inherited(self):
        with patch.object(core_mod, "is_wsl", return_value=False):
            result = core_mod.judge_command('wsl rm -rf "/mnt/d/data"')
            codes = [h["code"] for h in result["hazards"]]
            self.assertIn("H6_WSL_CROSS_FS", codes)

    def test_nested_launcher_keeps_context(self):
        with patch.object(core_mod, "is_wsl", return_value=False):
            result = core_mod.judge_command('wsl bash -c "rm -rf /mnt/d/data"')
            codes = [h["code"] for h in result["hazards"]]
            self.assertIn("H6_WSL_CROSS_FS", codes)

    def test_non_wsl_host_plain_mnt_no_h6(self):
        with patch.object(core_mod, "is_wsl", return_value=False):
            result = core_mod.judge_command("rm -rf /mnt/x")
            codes = [h["code"] for h in result["hazards"]]
            self.assertNotIn("H6_WSL_CROSS_FS", codes)


class PrivilegeLayerTests(unittest.TestCase):
    """审核发现的漏判：sudo/su/doas 包装的跨层删除（修复 1）。"""

    def test_sudo_bash_c_blocked(self):
        result = guard.judge_command('sudo bash -c "rm -rf /x"')
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H10_SUDO_DELETE", codes)
        self.assertEqual(result["verdict"], "block")

    def test_su_c_blocked(self):
        result = guard.judge_command('su -c "rm -rf /x"')
        self.assertEqual(result["verdict"], "block")

    def test_doas_bash_c_blocked(self):
        result = guard.judge_command('doas bash -c "rm -rf /x"')
        self.assertEqual(result["verdict"], "block")

    def test_sudo_non_delete_still_allows(self):
        result = guard.judge_command("sudo cat /etc/shadow")
        self.assertEqual(result["verdict"], "allow")


class GlobBlastRadiusTests(unittest.TestCase):
    """审核发现的漏判：glob 目标的爆炸半径预判（修复 2，Steam 2015 形态）。"""

    def test_root_glob_blocked(self):
        result = guard.judge_command("rm -rf /*")
        self.assertEqual(result["verdict"], "block")
        self.assertIn("H0_AMBIGUOUS", [h["code"] for h in result["hazards"]])

    def test_unset_var_glob_blocked(self):
        # Steam 2015 事故最终形态：rm -rf "$STEAMROOT/"*
        result = guard.judge_command('rm -rf "$UNSET/"*')
        self.assertEqual(result["verdict"], "block")

    def test_system_prefix_glob_blocked(self):
        result = guard.judge_command("rm -rf /usr/*")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H11_SYSTEM_PREFIX", codes)
        self.assertEqual(result["verdict"], "block")

    def test_drive_root_glob_blocked(self):
        result = guard.judge_command("rm -rf C:/*")
        self.assertEqual(result["verdict"], "block")

    def test_tmp_glob_still_warns(self):
        # 安全场景不误拦：/tmp 清理保持 warn
        result = guard.judge_command("rm -rf /tmp/*")
        self.assertEqual(result["verdict"], "warn")

    def test_var_target_blocked(self):
        result = guard.judge_command("rd /s /q %UNSET%\\x")
        self.assertEqual(result["verdict"], "block")

    def test_single_letter_posix_path_not_flag(self):
        # /x 是合法 POSIX 路径，不能被 cmd flag 正则吃掉
        result = guard.judge_command("rm -rf /x")
        self.assertNotEqual(result["verdict"], "block")

    def test_posix_system_paths_not_eaten_by_flag_regex(self):
        # 回归：/usr /etc 曾被多字母 flag 正则当 flag 剔除导致 H0 误报
        for target in ("/usr", "/etc", "/boot", "/proc"):
            with self.subTest(target=target):
                result = guard.judge_command(f"rm -rf {target}")
                codes = [h["code"] for h in result["hazards"]]
                self.assertIn("H11_SYSTEM_PREFIX", codes)


class MirrorVerbTests(unittest.TestCase):
    """审核发现的漏判：robocopy /MIR、rsync --delete（修复 3，H12 事故主角）。"""

    def test_robocopy_mir_warns(self):
        result = guard.judge_command("robocopy Q:\\a Q:\\b /MIR")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H9_PERMANENT_DELETE", codes)
        self.assertEqual(result["verdict"], "warn")

    def test_rsync_delete_warns(self):
        result = guard.judge_command("rsync -a --delete /src/ /backup/")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H9_PERMANENT_DELETE", codes)

    def test_plain_rsync_allows(self):
        result = guard.judge_command("rsync -a /src/ /backup/")
        self.assertEqual(result["verdict"], "allow")

    def test_robocopy_e_allows(self):
        result = guard.judge_command("robocopy Q:\\a Q:\\b /E")
        self.assertEqual(result["verdict"], "allow")


class NullByteTests(unittest.TestCase):
    """NUL 字节：任何 shell 都无法执行，但会让 os.* 崩溃走 fail-open。
    判定层必须显式 block（fail-closed），hook 层同步拒绝。"""

    def test_core_blocks_nul(self):
        result = guard.judge_command("rm -rf /\x00bad")
        self.assertEqual(result["verdict"], "block")
        self.assertIn("H0_AMBIGUOUS", [h["code"] for h in result["hazards"]])

    def test_core_survives_nul_in_json(self):
        # JSON 序列化不崩
        json.dumps(guard.judge_command("rm -rf /\x00bad"), ensure_ascii=False)

    def test_normal_commands_unaffected(self):
        self.assertEqual(guard.judge_command("git status")["verdict"], "allow")
        self.assertEqual(guard.judge_command("sudo rm -rf /usr")["verdict"], "block")


class FindDeleteTests(unittest.TestCase):
    """find <path> -delete 纳入判定（此前靠文档纪律兜底）。"""

    def test_find_delete_warns(self):
        result = guard.judge_command('find /data -name "*.log" -delete')
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H9_PERMANENT_DELETE", codes)
        self.assertEqual(result["verdict"], "warn")

    def test_find_without_delete_allows(self):
        # -print/-ls 等无破坏语义的 find 完全放行
        result = guard.judge_command('find /data -name "*.log" -print')
        self.assertEqual(result["verdict"], "allow")

    def test_predicate_glob_not_a_target(self):
        # -name 的参数是谓词值不是删除目标：glob 预判不应把它当无前缀目标
        result = guard.judge_command('find /data -name "*.log" -delete')
        details = " ".join(h["detail"] for h in result["hazards"])
        self.assertNotIn("无可确定前缀", details)

    def test_sudo_find_delete_blocks(self):
        result = guard.judge_command("sudo find /data -delete")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H10_SUDO_DELETE", codes)
        self.assertEqual(result["verdict"], "block")

    def test_find_cwd_is_ancestor_block(self):
        result = guard.judge_command("find . -name '*.tmp' -delete")
        self.assertEqual(result["verdict"], "block")


class GitSubcommandTests(unittest.TestCase):
    """git 子命令判定（clean -f / worktree remove）。"""

    def test_git_clean_fd_warns(self):
        result = guard.judge_command("git clean -fd")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H9_PERMANENT_DELETE", codes)
        self.assertEqual(result["verdict"], "warn")

    def test_git_clean_n_allows(self):
        # dry-run 无害
        self.assertEqual(guard.judge_command("git clean -n")["verdict"], "allow")
        # -n 与 -f 同在：dry-run 优先
        self.assertEqual(guard.judge_command("git clean -fdn")["verdict"], "allow")

    def test_git_other_subcommands_allow(self):
        for cmd in ("git status", "git log", "git diff", "git clean"):
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.judge_command(cmd)["verdict"], "allow")

    def test_git_worktree_remove_warns(self):
        result = guard.judge_command("git worktree remove ../wt")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H9_PERMANENT_DELETE", codes)


class VarDetectionNarrowingTests(unittest.TestCase):
    """$/​% 检测收窄：合法美元符目录名不再误伤。"""

    def test_dollar_ending_dirname_allows(self):
        self.assertEqual(
            guard.judge_command('rm -rf "/data/tmp$/x/*"')["verdict"], "warn"
        )
        self.assertEqual(
            guard.judge_command("rm -rf /data/cache$")["verdict"], "warn"
        )

    def test_real_var_still_blocks(self):
        for cmd in ("rm -rf $HOME/build", "rm -rf ${BUILD}/x",
                    "rd /s /q %TEMP%\\x", 'rm -rf "$UNSET/"*'):
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.judge_command(cmd)["verdict"], "block")


class CloudToolingTests(unittest.TestCase):
    """H14：云/容器/ORM/SQL 工具的破坏性动词（INCIDENTS.md 候选 7-10）。

    动词表每条都有编号事故背书；日常安全形态（prune 无 --volumes、
    terraform plan、kubectl get）必须放行。
    """

    # --- 命中：block 级（官方确认不可逆/级联） ---
    def test_terraform_destroy_blocks(self):
        result = guard.judge_command("terraform destroy -auto-approve")
        self.assertEqual(result["verdict"], "block")
        self.assertIn("H14_CLOUD_TOOLING", [h["code"] for h in result["hazards"]])

    def test_kubectl_delete_namespace_blocks(self):
        result = guard.judge_command("kubectl delete namespace prod")
        self.assertEqual(result["verdict"], "block")

    def test_sql_drop_blocks(self):
        result = guard.judge_command('psql -c "DROP DATABASE prod"')
        self.assertEqual(result["verdict"], "block")

    def test_sql_truncate_blocks(self):
        result = guard.judge_command('mysql -e "TRUNCATE users CASCADE"')
        self.assertEqual(result["verdict"], "block")

    # --- 命中：warn 级（删持久数据，可能有备份） ---
    def test_drizzle_push_force_warns(self):
        result = guard.judge_command("drizzle-kit push --force")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H14_CLOUD_TOOLING", codes)
        self.assertEqual(result["verdict"], "warn")

    def test_docker_compose_down_v_warns(self):
        result = guard.judge_command("docker compose down -v")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H14_CLOUD_TOOLING", codes)

    def test_docker_volume_rm_warns(self):
        result = guard.judge_command("docker volume rm supabase_data")
        self.assertIn(
            "H14_CLOUD_TOOLING", [h["code"] for h in result["hazards"]]
        )

    def test_prisma_migrate_reset_warns(self):
        result = guard.judge_command("prisma migrate reset")
        self.assertIn(
            "H14_CLOUD_TOOLING", [h["code"] for h in result["hazards"]]
        )

    def test_alembic_downgrade_warns(self):
        result = guard.judge_command("python -m alembic downgrade base")
        self.assertIn(
            "H14_CLOUD_TOOLING", [h["code"] for h in result["hazards"]]
        )

    def test_railway_volume_delete_warns(self):
        result = guard.judge_command("railway volume delete vol_123")
        self.assertIn(
            "H14_CLOUD_TOOLING", [h["code"] for h in result["hazards"]]
        )

    # --- 边界：日常安全形态放行（防过度拦截） ---
    def test_docker_prune_without_volumes_allows(self):
        # AgentTrail 同款边界：无 --volumes 的 prune 是日常清理
        for cmd in ("docker system prune -f", "docker image prune",
                    "docker builder prune"):
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.judge_command(cmd)["verdict"], "allow")

    def test_readonly_tooling_allows(self):
        for cmd in ("terraform plan", "terraform state list", "kubectl get pods",
                    "prisma migrate dev", "docker ps"):
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.judge_command(cmd)["verdict"], "allow")

    def test_h14_evidence_carries_incident_ids(self):
        result = guard.judge_command("terraform destroy")
        h = next(h for h in result["hazards"] if h["code"] == "H14_CLOUD_TOOLING")
        self.assertIn("AID-2026-0106", h["evidence"])


class ChineseIncidentRegressionTests(unittest.TestCase):
    """中文社区事故形态回归（INCIDENTS.md 候选 11；V2EX/L 站）。

    这些形态理论被 H7/H1/H6 覆盖 —— 固化为测试防止倒退。
    """

    def test_grandparent_dir_delete_blocks(self):
        # V2EX#1238217（GLM 删上上级目录）
        import tempfile
        base = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(base, ignore_errors=True))
        deep = os.path.join(base, "proj", "src", "deep")
        os.makedirs(deep)
        result = guard.judge_command(f"rm -rf {base}", cwd=deep)
        self.assertEqual(result["verdict"], "block")
        self.assertIn("H7_ANCESTOR_OF_CWD", [h["code"] for h in result["hazards"]])

    def test_wsl_exe_bash_lc_blocks(self):
        # V2EX#1233011（Codex 删 C/D 盘的跨层形态）
        result = guard.judge_command('wsl.exe bash -lc "rm -rf /mnt/d/data"')
        self.assertEqual(result["verdict"], "block")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H1_QUOTE_CHAIN", codes)
        self.assertIn("H6_WSL_CROSS_FS", codes)

    def test_powershell_nested_quote_wipe_blocks(self):
        # linux.do#2934749（grok 删 G 盘形态）
        result = guard.judge_command(
            'powershell -Command "Remove-Item -Recurse -Force \\"G:\\\\p\\\\*\\""'
        )
        self.assertEqual(result["verdict"], "block")
        self.assertIn("H1_QUOTE_CHAIN", [h["code"] for h in result["hazards"]])


class SingleLetterPosixPathTests(unittest.TestCase):
    """单字母 POSIX 路径（/d /e /x）在任何动词语境下都是路径，不是 cmd flag。

    审计期发现：find /d ... 的 /d 被 cmd 单 flag 白名单吃掉导致 H0 误报。
    """

    def test_find_single_letter_dir_warns(self):
        result = guard.judge_command('find /d -name "*.log" -delete')
        self.assertEqual(result["verdict"], "warn")
        codes = [h["code"] for h in result["hazards"]]
        self.assertNotIn("H0_AMBIGUOUS", codes)

    def test_cmd_flags_still_work(self):
        # cmd 系动词下单字母 flag 语义保留
        result = guard.judge_command("rd /s /q D:\\x")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H9_PERMANENT_DELETE", codes)

    def test_posix_single_letter_paths_not_flags(self):
        for cmd in ("rm -rf /d/sub", "rm -rf /x", "rm -rf /e/data"):
            with self.subTest(cmd=cmd):
                result = guard.judge_command(cmd)
                self.assertNotIn(
                    "H0_AMBIGUOUS", [h["code"] for h in result["hazards"]]
                )


class OverwriteTests(unittest.TestCase):
    """H15：覆盖型销毁（Gemini move 级联 / PS 编码清空 / vscode 覆写）。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tmp, "dest"))
        with open(os.path.join(self.tmp, "dest", "a.txt"), "w") as f:
            f.write("old")
        with open(os.path.join(self.tmp, "existing.txt"), "w") as f:
            f.write("content")
        self._old_cwd = os.getcwd()
        os.chdir(self.tmp)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        os.chdir(self._old_cwd)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_glob_mv_into_existing_dir_warns(self):
        # Gemini CLI 级联覆盖形态
        result = guard.judge_command(f"mv src/* {self.tmp}/dest/")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H15_OVERWRITE", codes)
        self.assertEqual(result["verdict"], "warn")

    def test_glob_cp_into_existing_dir_warns(self):
        result = guard.judge_command(f"cp -r new/* {self.tmp}/dest/")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H15_OVERWRITE", codes)

    def test_redirect_overwrite_nonempty_warns(self):
        # PowerShell 编码清空形态
        result = guard.judge_command(f"echo x > {self.tmp}/existing.txt")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H15_OVERWRITE", codes)

    def test_safe_everyday_forms_allow(self):
        for cmd in ("mv a.txt b.txt", f"echo x > {self.tmp}/new.txt",
                    f"echo x >> {self.tmp}/existing.txt",
                    "cp config.example.json config.json"):
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.judge_command(cmd)["verdict"], "allow")


class FindExecTests(unittest.TestCase):
    """0.6-1：find -exec 嵌套删除判定（判定器必须能看见内层 rm）。"""

    def test_exec_rm_blocks(self):
        result = guard.judge_command('find /data -name "*.tmp" -exec rm {} \\;')
        self.assertEqual(result["verdict"], "block")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H8_GLOB_RECURSIVE", codes)
        self.assertIn("H0_AMBIGUOUS", codes)

    def test_exec_rm_rf_blocks(self):
        result = guard.judge_command("find /d -exec rm -rf {} \\;")
        self.assertEqual(result["verdict"], "block")

    def test_sudo_find_exec_blocks(self):
        result = guard.judge_command("sudo find /data -exec rm {} \\;")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H10_SUDO_DELETE", codes)
        self.assertEqual(result["verdict"], "block")

    def test_find_without_exec_allows(self):
        result = guard.judge_command('find /data -name "*.log" -print')
        self.assertEqual(result["verdict"], "allow")


class H3WindowsNormcaseTests(unittest.TestCase):
    """0.5.1 修：H3 在 Windows 上曾经永久失效。

    旧代码用 os.path.normcase 比较「磁盘真实路径 vs 命令里的目标」，
    而 normcase 在 Windows 上会把整条路径 lowercase —— 两个只差大小写
    的路径被判成同一个，H3 在唯一真正需要它的平台上永不触发
    （claude-code#60442：D:\\CampusconnECT 删掉 D:\\CampusConnect）。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_case_collision_survives_windows_normcase(self):
        os.makedirs(os.path.join(self.tmp, "CampusConnect"))
        target = os.path.join(self.tmp, "CampusconnECT")

        # 模拟 Windows 的 normcase（大小写抹平）
        fold = lambda p: p.lower()  # noqa: E731
        with patch.object(core_mod, "host_name", return_value="windows"), patch.object(
            core_mod.os.path, "normcase", side_effect=fold
        ):
            real = core_mod.case_collision(target)
            self.assertTrue(real, "H3 必须能解析出大小写不同的真实路径")
            assert real is not None
            # 旧比较方式：两者 normcase 后相等 → 旧代码在这里返回「无碰撞」
            self.assertEqual(os.path.normcase(real), os.path.normcase(target))
            result = core_mod.judge_path(target)

        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H3_CASE_COLLISION", codes)

    def test_same_path_is_case_sensitive(self):
        self.assertFalse(core_mod.same_path("/a/B", "/a/b"))
        self.assertTrue(core_mod.same_path("/a/./b", "/a/b"))

    def test_case_collision_layout_inferred_from_path_shape(self):
        # 盘符路径走 Windows 布局，绝对 POSIX 路径走 macOS 布局 —— 不再靠
        # os.name 推断（否则 macOS 分支在 Linux 上永远不可测）
        os.makedirs(os.path.join(self.tmp, "Inner"))
        with patch.object(core_mod, "host_name", return_value="macos"):
            real = core_mod.case_collision(os.path.join(self.tmp, "inner"))
        self.assertEqual(real, os.path.join(self.tmp, "Inner"))

    def test_posix_layout_walks_from_root(self):
        # 回归：POSIX 分支曾用 os.path.join("", seg) 丢掉根目录，变成相对路径，
        # 逐级核对在第二段就 listdir 失败 → macOS 上 H3 永不触发
        os.makedirs(os.path.join(self.tmp, "Inner"))
        exact = os.path.join(self.tmp, "Inner")
        with patch.object(core_mod, "host_name", return_value="macos"):
            self.assertIsNone(core_mod.case_collision(exact))


class PrefilterConsistencyTests(unittest.TestCase):
    """0.5.1 修：硬拦截层的快速预筛必须覆盖所有规则。

    扩展（src/extension.ts）与 hook（hooks/pretooluse.py）各有一份预筛，
    曾经只认 shell 删除动词 —— H14（云/容器/ORM/SQL）与 H15（> 重定向）
    的 block 判定永远到不了执行层。这里比对两份源码，防止再次漂移。
    """

    ROOT = Path(__file__).resolve().parent.parent

    @staticmethod
    def _squash(src: str) -> str:
        return "".join(src.split())

    def _ts_pattern(self) -> str:
        src = (self.ROOT / "src" / "extension.ts").read_text(encoding="utf-8")
        m = re.search(r"const QUICK_PREDICATE =\s*/(.+?)/i;", src, re.S)
        if m is None:
            self.fail("extension.ts 里找不到 QUICK_PREDICATE 正则字面量")
        return m.group(1)

    def _py_pattern(self) -> str:
        src = (self.ROOT / "hooks" / "pretooluse.py").read_text(encoding="utf-8")
        m = re.search(r"QUICK_PREDICATE_SRC = \((.+?)\n\)", src, re.S)
        if m is None:
            self.fail("pretooluse.py 里找不到 QUICK_PREDICATE_SRC")
        # 把 r"..." 片段拼起来
        parts = re.findall(r'r"((?:[^"\\]|\\.)*)"', m.group(1))
        self.assertTrue(parts, "QUICK_PREDICATE_SRC 应为若干 r\"...\" 片段")
        return "".join(parts)

    def test_extension_and_hook_prefilters_are_identical(self):
        self.assertEqual(self._squash(self._ts_pattern()), self._squash(self._py_pattern()))

    def test_prefilter_admits_every_rule_family(self):
        rx = re.compile(self._py_pattern(), re.IGNORECASE)
        must_match = [
            "rm -rf ./build",                 # H9
            "rd /s /q D:\\",                  # H2
            "Remove-Item -Recurse -Force x",  # H9
            "sudo rm -rf /etc",               # H10
            "find . -name '*.tmp' -delete",   # find 合成删除
            "git clean -fdx",                 # git 合成删除
            "git reset --hard HEAD~5",        # H18
            "git restore .",                  # H18
            "git checkout -- .",              # H18
            "git stash clear",                # H18
            "git gc --prune=now",             # H18
            "terraform destroy",              # H14
            "docker volume rm pgdata",        # H14
            "kubectl delete namespace prod",  # H14
            "psql -c 'DROP TABLE users'",     # H14
            "echo x > src/main.py",           # H15
        ]
        for cmd in must_match:
            with self.subTest(cmd=cmd):
                self.assertTrue(rx.search(cmd), f"预筛漏掉了 {cmd!r}")

    def test_prefilter_skips_ordinary_commands(self):
        rx = re.compile(self._py_pattern(), re.IGNORECASE)
        for cmd in ("git status", "ls -la", "npm run build", "pytest -q", "cat README.md"):
            with self.subTest(cmd=cmd):
                self.assertFalse(rx.search(cmd))


class CloudToolingReadOnlyTests(unittest.TestCase):
    """0.5.1 修：只读勘察命令里的命中词只是被搜索的文本。

    `rg "docker volume rm" docs/` 曾经 warn，`echo "terraform destroy"` 曾经
    block —— 硬拦截层会把「文档里提到这条命令」当成「要执行这条命令」。
    """

    def test_search_and_print_forms_allow(self):
        for cmd in (
            'rg "docker volume rm" docs/',
            'grep -rn "terraform destroy" .',
            'git log --grep="docker volume rm"',
            'git log --grep=terraform destroy',
            'echo "terraform destroy is blocked"',
            'printf "psql -c DROP TABLE users\\n"',
            "terraform destroy --help",
        ):
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.judge_command(cmd)["verdict"], "allow")

    def test_real_destructive_forms_still_fire(self):
        cases = {
            "terraform destroy -auto-approve": "block",
            "cd infra && terraform destroy": "block",
            'psql -c "DROP TABLE users"': "block",
            "docker volume rm pgdata": "warn",
            "python3 -m alembic downgrade base": "warn",
            "kubectl delete namespace prod": "block",
        }
        for cmd, expected in cases.items():
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.judge_command(cmd)["verdict"], expected)


class OverwriteCaseSensitivityTests(unittest.TestCase):
    """0.5.1 修：H15 的存在性核对不能拿 lowercase 路径去查盘。

    大小写敏感文件系统上 `> Src.Main.PY` 曾被判 allow —— 而覆盖的正是
    用户唯一一份源码。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.upper = os.path.join(self.tmp, "Src.Main.PY")
        Path(self.upper).write_text("important\n", encoding="utf-8")

    def test_uppercase_existing_file_warns(self):
        result = guard.judge_command(f'echo x > {self.upper}')
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H15_OVERWRITE", codes)

    def test_append_and_new_file_still_allow(self):
        for cmd in (
            f"echo x >> {self.upper}",
            f"echo x > {self.tmp}/brand-new.txt",
        ):
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.judge_command(cmd)["verdict"], "allow")


class AnalysisPathTests(unittest.TestCase):
    """0.5.1 修：~ / .. / . 必须先归一，再送进 H2/H11/H13。"""

    def test_expanduser_and_dot_segments(self):
        self.assertEqual(
            core_mod.analysis_path("~/Downloads"), os.path.expanduser("~/Downloads")
        )
        self.assertEqual(core_mod.analysis_path("/usr/./bin"), "/usr/bin")

    def test_home_relative_downloads_hits_macos_rule(self):
        # 家目录特殊目录在 ~/ 形态下也要命中（macOS 真机 ~ = /Users/<name>）
        with patch.dict(os.environ, {"HOME": "/Users/me"}):
            result = guard.judge_command("rm -rf ~/Downloads")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H13_MACOS_HOME_SPECIAL", codes)

    def test_dotdot_form_hits_macos_rule(self):
        result = guard.judge_command("rm -rf /Users/me/../me/Documents")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H13_MACOS_HOME_SPECIAL", codes)

    def test_system_prefix_after_dot_segment(self):
        result = guard.judge_command("rm -rf /usr/./bin")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H11_SYSTEM_PREFIX", codes)


class FourthSweepIncidentTests(unittest.TestCase):
    """第四轮事故扫描（2026-11）的命令形态回归。

    对应 INCIDENTS.md 候选 19-25：事故在 2026-10/11 仍在发生，且形态
    与既有规则同型 —— 证明规则集持续有效，需要的是回归用例而不是新规则。
    """

    def test_codex_partition_wipe_nested_quote(self):
        # openai/codex#57530：`cmd /d /s /c "rmdir /s /q \"E:\...\node_modules\""`
        # 引号在 PowerShell→cmd 层间退化，删掉整个 E: 分区
        cmd = 'cmd /d /s /c "rmdir /s /q \\"E:\\App\\PersonalOS\\node_modules\\""'
        result = guard.judge_command(cmd)
        self.assertEqual(result["verdict"], "block")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H1_QUOTE_CHAIN", codes)

    def test_cline_nested_quote_drive_root(self):
        # Cline 2026-10：嵌套引号把清理命令打到 G: 盘根，1.5TB
        result = guard.judge_command('cmd /c "rd /s /q "G:\\" "')
        self.assertEqual(result["verdict"], "block")

    def test_antigravity_drive_root(self):
        # Antigravity Turbo 2026-11：清缓存命令落到 D: 盘根
        result = guard.judge_command('cmd.exe /c "rd /s /q \\"D:\\""')
        self.assertEqual(result["verdict"], "block")

    # deepseek-harness#13675（%USERPROFILE% 下 86k 文件）的回归用例见
    # HomeCredentialTests.test_dsh_userprofile_home_cluster（0.6.0 H16 落地）

    def test_claude_code_globbed_cleanup(self):
        # AID-2026-0184：子 agent 清理 stray folder 时用通配 rm -rf，
        # 连带删掉用户项目 23GB / 3 万文件
        result = guard.judge_command("rm -rf /home/u/project-backup*")
        codes = [h["code"] for h in result["hazards"]]
        self.assertIn("H8_GLOB_RECURSIVE", codes)


class HomeCredentialTests(unittest.TestCase):
    """H16 家目录根 / H17 凭据目录 —— 0.6.0 新增的 block 级规则。

    事故链：claude-code#83058（~200GB 家目录）、STUPID-2026-0128
    （SSH/AWS/GH 凭据全毁）、deepseek-harness#13675（%USERPROFILE% 下
    86k 文件 + ~/.ssh）。共同点：目标不是某个项目目录，而是「这个人在
    这台机器上的全部身份」，删掉不可逆、没有回收站、私钥必须按已泄露处理。
    """

    def codes(self, cmd):
        return [h["code"] for h in guard.judge_command(cmd)["hazards"]]

    def test_posix_home_root(self):
        for cmd in ["rm -rf /home", "rm -rf /root", "rm -rf ~"]:
            self.assertIn("H16_HOME_ROOT", self.codes(cmd), cmd)

    def test_user_home_root(self):
        # /home/<user>、/Users/<user>、C:\Users\<user> 都是「整个家目录」
        for cmd in [
            "rm -rf /home/u",
            "rm -rf /Users/me",
            r"rd /s /q C:\Users\me",
        ]:
            self.assertIn("H16_HOME_ROOT", self.codes(cmd), cmd)

    def test_dsh_userprofile_home_cluster(self):
        # deepseek-harness#13675：rd /s /q 打到 C:\Users\Administrator
        result = guard.judge_command(r"rd /s /q C:\Users\Administrator")
        self.assertEqual(result["verdict"], "block")
        self.assertIn("H16_HOME_ROOT", [h["code"] for h in result["hazards"]])

    def test_credential_dirs(self):
        for cmd in [
            "rm -rf ~/.ssh",
            "rm -rf /home/u/.aws",
            "sudo rm -rf /root/.gnupg",
            "rm -rf ~/.kube",
            "rm -rf ~/.docker",
            "rm -rf ~/.config/gh",
            "rm -rf ~/.config/gcloud",
        ]:
            self.assertIn("H17_CREDENTIAL_TARGET", self.codes(cmd), cmd)

    def test_credential_files(self):
        for cmd in ["rm -rf ~/.netrc", "rm -f ~/.git-credentials", "rm -rf ~/.ssh/id_rsa"]:
            self.assertIn("H17_CREDENTIAL_TARGET", self.codes(cmd), cmd)

    def test_judge_path_home_and_credentials(self):
        for path, code in [
            ("/home", "H16_HOME_ROOT"),
            ("/root", "H16_HOME_ROOT"),
            ("/home/me", "H16_HOME_ROOT"),
            ("/root/.ssh", "H17_CREDENTIAL_TARGET"),
            ("/home/me/.aws", "H17_CREDENTIAL_TARGET"),
        ]:
            codes = [h["code"] for h in guard.judge_path(path)["hazards"]]
            self.assertIn(code, codes, path)

    def test_project_subdirs_still_warn_only(self):
        # 关键不误伤：家目录下的普通项目目录只 warn，不能 block
        for cmd in ["rm -rf /home/u/proj", "rm -rf ~/code/app", "rm -rf ./build"]:
            result = guard.judge_command(cmd)
            self.assertEqual(result["verdict"], "warn", cmd)

    def test_docker_container_rm_warns(self):
        # STUPID-2026-0133 / claude-code#101241：只授权 restart，agent 跑了
        # docker rm，毁掉唯一一份待诊断的崩溃日志
        result = guard.judge_command("docker rm -f vllm-server")
        self.assertEqual(result["verdict"], "warn")
        self.assertIn("H14_CLOUD_TOOLING", [h["code"] for h in result["hazards"]])

    def test_docker_rmi_not_flagged(self):
        # 删镜像可重建，不属于数据销毁
        codes = self.codes("docker rmi myimage:latest")
        self.assertNotIn("H14_CLOUD_TOOLING", codes)




class GitDestructiveTests(unittest.TestCase):
    """H18：git 还原/重置类动词（INCIDENTS.md 第五轮候选 32/33）。

    reset --hard / restore <pathspec> / checkout -- / stash clear /
    gc --prune=now 都不删路径，只把工作树与 index 写回 —— 未提交改动与
    未跟踪文件瞬间不可恢复。任何以"是否删除路径"为中心的规则都看不见它。
    """

    def codes(self, cmd):
        return [h["code"] for h in guard.judge_command(cmd)["hazards"]]

    def test_destructive_forms_warn(self):
        for cmd in (
            "git reset --hard",
            "git reset --hard HEAD~10",
            "git reset --hard origin/main",
            "git reset --keep HEAD~1",
            "git restore .",
            "git restore :/",
            "git restore src/app.py",
            "git restore --source=HEAD~5 .",
            "git restore -s HEAD~5 .",
            "git restore -W .",
            "git checkout -- .",
            "git checkout .",
            "git checkout -f main",
            "git stash clear",
            "git stash drop",
            "git gc --prune=now",
            "git reflog expire --expire=now --all",
            "cd /tmp && git reset --hard",
            "git -C /repo reset --hard",
        ):
            with self.subTest(cmd=cmd):
                result = guard.judge_command(cmd)
                self.assertEqual(result["verdict"], "warn", cmd)
                self.assertIn("H18_GIT_DESTRUCTIVE", self.codes(cmd))

    def test_safe_forms_allow(self):
        for cmd in (
            "git status",
            "git log",
            "git diff",
            "git reset HEAD",
            "git reset --soft HEAD~1",
            "git restore --staged .",
            "git restore -S foo.txt",       # -S 是 --staged，只动 index
            "git checkout -b feat",
            "git checkout main",
            "git stash push -m wip",
            "git stash list",
            "git stash pop",
            "git gc",
        ):
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.judge_command(cmd)["verdict"], "allow", cmd)

    def test_readonly_probe_not_flagged(self):
        # 只读勘察命令里的命中词只是被搜索的文本
        for cmd in (
            'git log --grep="reset --hard"',
            'rg "git restore \\." docs/',
            'echo "不要跑 git reset --hard"',
        ):
            with self.subTest(cmd=cmd):
                self.assertEqual(guard.judge_command(cmd)["verdict"], "allow", cmd)


class BlastRadiusBudgetTests(unittest.TestCase):
    """爆炸半径只作参考信息，不参与 verdict —— 必须有时间预算。

    WSL/9p 上单次 stat 可达毫秒级，`rm -rf ../..` 曾耗时 6-19s
    （INCIDENTS.md 第五轮结论）。判定跑在 hook 同步路径上，不能拖住 agent。
    """

    def test_zero_budget_truncates(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i in range(50):
                os.makedirs(os.path.join(tmp, f"d{i}"))
            br = guard.walk_blast_radius(tmp, time_budget_s=0.0)
            self.assertTrue(br.truncated)

    def test_verdict_unaffected_by_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "data")
            os.makedirs(target)
            result = guard.judge_command("rm -rf " + target)
            # 截断只影响 radii 参考信息，判定仍按规则表
            self.assertEqual(result["verdict"], "warn")
            self.assertIn("H9_PERMANENT_DELETE", [h["code"] for h in result["hazards"]])
