"""纯字符串/文件系统路径助手 —— 不依赖本包其他模块，供 core 与 platform 共用。"""

from __future__ import annotations

import ntpath
import os
import re
import stat

# 删除类动词（跨 cmd / PowerShell / POSIX / 各语言运行时）
DELETE_VERBS_WIN = {"del", "erase", "rd", "rmdir"}
DELETE_VERBS_PS = {"remove-item", "ri", "rm", "del", "erase", "rd", "rmdir"}
DELETE_VERBS_POSIX = {"rm", "rmdir", "unlink", "shred"}

MOVE_VERBS = {
    "move", "mv", "move-item", "ren", "rename", "rename-item",
    "xcopy", "robocopy", "rsync",
}

# 提权动词也算一层"shell"：`sudo bash -c "rm ..."` / `su -c "..."` 与
# `cmd /c "..."` 一样是层间跳转，内层目标必须递归判定。
SHELL_LAUNCHERS = {"cmd", "powershell", "pwsh", "bash", "sh", "wsl", "zsh",
                   "sudo", "su", "doas"}

# 递归语义的短选项字母：-r / -rf / -Recurse / /s / /e
RECURSIVE_SHORT = set("rRsSe")
RECURSIVE_LONG = {"--recursive", "-recurse", "--recurse", "-Recurse"}
# 强制/静默语义：-f / -rf / /q / /f / /y
FORCE_SHORT = set("fFqQyY")
FORCE_LONG = {
    "--force", "-force", "--yes", "-yes",
    "/q", "/f", "/y", "/Q", "/F", "/Y",
}

# Linux 系统关键前缀（H11）：递归删除会破坏操作系统本体或全部用户数据。
# 分两组管理命中深度，避免把用户日常工作路径误判成系统目标：
#   OS 关键组：前缀本身或其直接子目录命中（/usr、/usr/bin）——
#     这些是包管理器领地，agent 删它们几乎必然是事故；
#   用户数据组（/home /var /opt /srv /root）：仅前缀本身命中——
#     /home/u/proj 是 Linux 用户的日常工作目录，误拦会让工具被禁用，
#     而 `rm -rf /home`（整目录）仍必须 block。
OS_CRITICAL_PREFIXES = {
    "usr", "etc", "bin", "sbin", "lib", "lib32", "lib64", "libx32",
    "boot", "proc", "sys", "dev",
}
USER_DATA_PREFIXES = {"home", "var", "opt", "srv", "root"}
SYSTEM_PREFIXES = OS_CRITICAL_PREFIXES | USER_DATA_PREFIXES

# 提权动词（H10）
PRIVILEGE_ESCALATORS = {"sudo", "doas", "su"}

# ---------------------------------------------------------------------------
# H14 云/容器/ORM/SQL 工具的破坏性动词（每条动词都有已归档事故背书，
# 见 INCIDENTS.md 第二轮扫描 7-10 号候选）
# ---------------------------------------------------------------------------

# (工具, 形态) -> (级别说明)。匹配基于命令文本的小写形态。
# warn = 删除作用于持久数据但可能有备份；block = 官方明确不可逆或级联全删。

# docker：只有"碰数据卷"的形态才命中；prune 不带 --volumes 是日常清理
DOCKER_DESTRUCTIVE = {
    "docker volume rm",            # claude-code#14944 删 Supabase 卷
    "docker volume prune --all",
    "docker system prune --volumes",      # claude-code#41357
    "docker system prune -a --volumes",
    "docker system prune -af --volumes",
    "docker compose down -v",      # deedglass：删 named volumes（数据库数据）
}

# kubernetes：namespace 是级联删除放大器（agenticcontrolplane/deedglass）
K8S_DESTRUCTIVE = {
    "kubectl delete namespace",
    "kubectl delete ns",
    "kubectl delete pv",
    "kubectl delete pvc",
}

# ORM / 迁移工具（Prisma 官方博客承认的威胁面；alembic/drizzle 有编号事故）
ORM_DESTRUCTIVE = {
    "prisma migrate reset",             # Supabase 生产清库
    "prisma db push --force-reset",
    "alembic downgrade base",           # claude-code#26913 清 21 表
    "drizzle-kit push --force",         # claude-code#27063 清生产库
}

# 云 CLI（PocketOS/Terraform 事故）
CLOUD_CLI_DESTRUCTIVE = {
    "terraform destroy",                # DataTalks.Club 2.5 年生产设施
    "pulumi destroy",
    "railway volume delete",
    "aws s3 rb",
    "gcloud sql instances delete",
    "supabase db reset",
    "kiro environment delete",   # AWS Kiro 2025-12：删环境重建致 13h 故障（FT 报道）
    "neon db sql",               # GPT-5.6 Sol 经 neon CLI TRUNCATE users 表（2026-07）
}

# macOS 家目录特殊目录（H13）：Finder / Time Machine / iCloud / 应用依赖
MACOS_HOME_SPECIALS = {
    "Desktop", "Documents", "Downloads", "Library",
    "Movies", "Music", "Pictures", "Public", "Applications",
}

# cmd 的选项形如 /s /q /f /e /r /t /c /k /d —— 单个或两个字母，且没有后续斜杠。
# 刻意收紧：/mnt/d、/usr/bin 这类挂载/系统路径不会命中；/x 这类单字母 POSIX
# 绝对路径也不会命中（x/y 等字母同时是合法目录名，只用两个字母都出现的
# cmd flag 集合做白名单，而不是任意 A-Za-z）。
_CMD_FLAG_LETTERS = "defkqrstyDEFGKQRSTY"
_CMD_FLAG_RE = re.compile(rf"^/[{_CMD_FLAG_LETTERS}]{{1,2}}$")

# 未展开 shell/cmd 变量形态：$VAR、${VAR}、%VAR%（$/% 后必须有变量名字符）
_SHELL_VAR_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%")

_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def is_drive_root(path: str) -> bool:
    """卷根判定：盘符根（D:\\、D:/、D:）、POSIX 根 /、WSL 挂载卷根 /mnt/d。"""
    p = path.strip().strip("'\"")
    if not p:
        return False
    if p == "/" or p == "\\":
        return True
    drive, rest = ntpath.splitdrive(p)
    if drive and rest.strip("\\/") == "":
        return True
    if len(p) == 2 and p[1] == ":":
        return True
    # WSL 形态 /mnt/d  /mnt/d/
    norm = p.replace("\\", "/").rstrip("/")
    return norm.startswith("/mnt/") and len(norm) == len("/mnt/") + 1


def is_wsl_windows_mount(path: str) -> bool:
    norm = path.replace("\\", "/").rstrip("/")
    # /mnt/<盘> 本身是卷根（走 H2），只有盘下更深的路径才属于 H6
    return norm.startswith("/mnt/") and len(norm) > len("/mnt/") + 1


def is_windows_style_path(path: str) -> bool:
    """盘符形态或含反斜杠的路径。"""
    p = path.strip().strip("'\"")
    if not p:
        return False
    drive, _ = ntpath.splitdrive(p)
    if drive:
        return True
    return "\\" in p


def is_posix_style_path(path: str) -> bool:
    p = path.strip().strip("'\"")
    return p.startswith("/")


def posix_system_prefix(path: str) -> str | None:
    """若目标命中 Linux 系统关键前缀，返回该前缀（如 /usr），否则 None。

    命中深度按事故画像收紧：Steam 2015 事故（`rm -rf "$STEAMROOT/"*`
    退化为 `rm -rf /*`）打中的是顶层目录本身。OS 关键组允许到直接
    子目录（/usr/bin）；用户数据组（/home 等）只有前缀本身才命中，
    让 /home/u/proj 这类日常工作路径照常放行。
    """
    p = path.strip().strip("'\"")
    if not p.startswith("/"):
        return None
    parts = [seg for seg in p.replace("\\", "/").split("/") if seg]
    if not parts:
        return None
    first = parts[0]
    if first in OS_CRITICAL_PREFIXES and len(parts) <= 2:
        return "/" + first
    if first in USER_DATA_PREFIXES and len(parts) == 1:
        return "/" + first
    return None


def macos_home_special(path: str) -> str | None:
    """若目标形如 /Users/<name>/<特殊目录>，返回该目录名，否则 None。"""
    p = path.strip().strip("'\"")
    if not p.startswith("/Users/"):
        return None
    parts = [seg for seg in p.split("/") if seg]
    # /Users/<name>/<special> —— parts = [Users, name, special]
    if len(parts) >= 3 and parts[2] in MACOS_HOME_SPECIALS:
        return parts[2]
    return None


def has_cjk(s: str) -> bool:
    for ch in s:
        cp = ord(ch)
        if (
            0x4E00 <= cp <= 0x9FFF
            or 0x3400 <= cp <= 0x4DBF
            or 0x3000 <= cp <= 0x303F
            or 0xFF00 <= cp <= 0xFFEF
            or 0x20000 <= cp <= 0x2FA1F
        ):
            return True
    return False


# H16 家目录 / 凭据目录：递归删除这里 = 毁掉一个人在机器上的全部身份
# （SSH/AWS/GitHub 凭据、未备份的工作成果）。依据见 INCIDENTS.md 候选 21-23：
#   家目录整体 ~200GB（claude-code#83058）、700GB 主目录、
#   %USERPROFILE% 下 86k 文件（deepseek-harness#13675）、~/.ssh 全毁。
POSIX_HOME_ROOTS = {"home", "root"}

# 凭据/密钥目录：按段序列匹配，不限前缀（~/.ssh、/home/u/.ssh、C:\Users\u\.ssh 同判）
CREDENTIAL_DIRS = {
    (".ssh",), (".aws",), (".gnupg",), (".pki",), (".kube",), (".docker",),
    (".config", "gh"), (".config", "gcloud"),
}
# 单个凭据文件（删掉一个私钥同样是不可逆的凭据丢失）
CREDENTIAL_FILES = {
    ".netrc", ".git-credentials", ".npmrc", ".pypirc",
    "id_rsa", "id_ed25519", "id_ecdsa",
}


def home_destruction(path: str) -> tuple[str, str] | None:
    """H16/H17：目标是家目录根本身、或家目录下的凭据目录/文件。

    返回 ("home" | "cred", 描述文本)，否则 None。
    入参应是归一后的形态（analysis_path 已展开 ~ / $HOME / %USERPROFILE%）。
    """
    p = path.strip().strip("'\"")
    if not p:
        return None
    norm = p.replace("\\", "/")
    # 盘符路径（C:/Users/...）与 POSIX 路径共用 split，但跳过驱动器段
    segs = [s for s in norm.split("/") if s and not (len(s) == 2 and s[1] == ":")]
    if not segs:
        return None
    low = [s.lower() for s in segs]

    # 1) POSIX 家目录根：/home、/root、/home/<user>
    if len(low) == 1 and low[0] in POSIX_HOME_ROOTS:
        return "home", f"家目录根 `/{low[0]}`（所有用户数据与凭据）"
    # 2) 家目录根：/home/<user>、/Users/<user>、C:\\Users\\<user>（恰好两段）
    if len(low) == 2 and low[0] in ("home", "users"):
        return "home", f"家目录根 `/{segs[0]}/{segs[1]}`（全部个人数据与凭据）"

    # 3) 凭据目录：任一段序列命中 CREDENTIAL_DIRS
    for cred in CREDENTIAL_DIRS:
        n = len(cred)
        for i in range(len(low) - n + 1):
            if tuple(low[i:i + n]) == cred:
                shown = segs[i] if n == 1 else "/".join(segs[i:i + n])
                return "cred", f"凭据/密钥目录 `{shown}`"
    # 4) 凭据文件
    if low[-1] in CREDENTIAL_FILES:
        return "cred", f"凭据文件 `{segs[-1]}`"
    return None


def same_path(a: str, b: str) -> bool:
    """大小写敏感的字面比较（H3 用）。

    os.path.normcase 在 Windows 上会 lowercase 整条路径 —— 用它比较
    "目标 vs 磁盘真实路径" 等于把 H3 在唯一真正需要它的平台上关掉：
    D:\\CampusconnECT 与 D:\\CampusConnect 会被判成同一个路径。
    normpath 只做分隔符/.. 归一，保留大小写。
    """
    try:
        return os.path.normpath(os.path.expanduser(a)) == os.path.normpath(
            os.path.expanduser(b)
        )
    except (TypeError, ValueError, OSError):
        return False


def analysis_path(target: str) -> str:
    """把目标归一成"判定用的绝对形态"：展开 ~ 与 $HOME、合并 .. / .、
    统一分隔符，但**不做存在性检查也不做 realpath**（realpath 会跟掉
    junction，H4 需要看到链接本身）。

    目的：让 `~/Downloads`、`/Users/me/../me/Documents`、`D:\\a\\..\\`
    这类形态在 H2/H11/H13 面前与它们的绝对形态等价。
    """
    p = target.strip().strip("'\"")
    if not p:
        return p
    try:
        p = os.path.expanduser(os.path.expandvars(p))
    except (TypeError, ValueError):
        return p
    if is_windows_style_path(p) and not p.startswith("/"):
        return ntpath.normpath(p)
    return os.path.normpath(p) if p.startswith("/") else p


def is_ancestor_of_cwd(target: str, cwd: str) -> bool:
    try:
        t = os.path.abspath(os.path.expanduser(target))
        c = os.path.abspath(cwd)
    except Exception:
        return False
    if t == c:
        return True
    try:
        return os.path.commonpath([t, c]) == t and t != c
    except ValueError:
        return False


def human_bytes(n: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    size: float = n * 1.0
    for i, unit in enumerate(units):
        if size < 1024 or i == len(units) - 1:
            if i == 0:
                return f"{n} B"
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def overwrite_risk(command: str) -> str | None:
    """H15：覆盖型销毁检测（Gemini CLI move 级联 / vscode 覆写 / PS 编码清空）。

    三种命中形态，全部要求"覆盖已存在内容"这个前提：
      1. 通配符 mv/cp 批量落入已存在目录（Gemini 事故：mkdir 失败仍继续）
      2. > 重定向目标文件已存在且非空（PowerShell 编码清空事故）
      3. mv/cp 不带 -n/-i 且目标为已存在目录下的同名路径（vscode 覆写）
    单文件改名、写新文件、mkdir 后首次写入：放行（噪声控制）。
    返回形态描述，不命中 None。
    """
    import os as _os
    # 保留大小写：目标路径要做真实存在性核对，lowercase 后
    # 在大小写敏感的 FS（ext4/APFS 敏感卷）上会永远查不到
    # （0.5.1 修：`> Src.Main.PY` 曾被判成 allow）
    norm = _norm_cmd_preserve_case(command)

    # 形态 1/3：mv / cp 批量覆盖（通配符源 + 已存在目标目录）
    # 允许 -r/-rf/-a 等旗标夹在动词与源之间
    m = re.search(
        r"\b(mv|cp)\s+(?:-[a-zA-Z]+\s+)?(\S*\*[\S\s]*?)\s+(\S+)$",
        norm,
        re.IGNORECASE,
    )
    if m and "*?" not in m.group(3):
        dest = m.group(3).strip("'\"")
        if _os.path.isdir(dest):
            return (
                f"批量覆盖：{m.group(1)} 通配源 → 已存在目录 {dest!r}"
                "（同名文件将被无声覆盖）"
            )

    # 形态 2：> 重定向到已存在非空文件（>> 追加不拦：负向前瞻排除 >>）
    m = re.search(
        r"(?:^|&&|;)\s*[^&;]*?(?<!>)>(?!>)\s*(\S+)\s*(?:2>|&|$)",
        norm,
    )
    if m:
        target = m.group(1).strip("'\"")
        if _os.path.isfile(target):
            try:
                if _os.path.getsize(target) > 0:
                    return f"重定向覆盖：> {target!r}（文件已存在且非空，内容将被清空重写）"
            except OSError:
                pass
    return None


def _norm_cmd(text: str) -> str:
    return " ".join(text.lower().split())


def _norm_cmd_preserve_case(text: str) -> str:
    """只归一空白，不动大小写（路径要拿去核磁盘）。"""
    return " ".join(text.split())


# 只读勘察类命令：它们出现在命令行时，命中词很可能只是被搜索/打印的
# 文本，而不是要执行的动词（`rg "docker volume rm" docs/`、
# `git log --grep="terraform destroy"`、`echo "不要跑 terraform destroy"`）。
_READONLY_HEADS = {
    "grep", "rg", "ag", "ack", "egrep", "fgrep", "ack-grep",
    "echo", "printf", "cat", "head", "tail", "less", "more", "bat",
    "man", "which", "whereis", "type", "history", "ls", "dir", "stat",
    "file", "diff", "wc",
}
# git 只读子命令（其余 git 子命令仍按原样匹配）
_READONLY_GIT_SUBS = {
    "log", "show", "grep", "diff", "blame", "status", "branch",
    "remote", "tag", "rev-parse", "ls-files", "describe", "shortlog",
}


def _readonly_head(norm: str) -> bool:
    """命令首段（跳过 cd … &&）是否为只读勘察类命令。"""
    body = norm.strip()
    for _ in range(4):
        stripped = re.sub(r"^cd\s+[^&;|]+\s*(?:&&|;|\|\|)\s*", "", body)
        if stripped == body:
            break
        body = stripped
    tokens = body.split()
    if not tokens:
        return False
    head = tokens[0].lstrip("(").lower()
    if head == "git":
        sub = tokens[1].lower() if len(tokens) > 1 else ""
        return sub in _READONLY_GIT_SUBS
    return head in _READONLY_HEADS


def _inside_quotes(norm: str, pos: int) -> bool:
    """pos 处是否处于引号内（单引号或双引号奇数个即在内）。"""
    before = norm[:pos]
    return (before.count('"') % 2 == 1) or (before.count("'") % 2 == 1)


def cloud_tool_match(command: str) -> tuple[str, str] | None:
    """H14：命令是否命中云/容器/ORM 工具的破坏性形态。

    返回 (命中形态, 事故依据摘要)，不命中返回 None。
    先做直接前缀/包含匹配；SQL 破坏语句经引号内提取二次检测。
    """
    norm = _norm_cmd(command)
    # 只读勘察命令（grep/rg/echo/git log …）里的命中词只是被搜索的文本，
    # 不是要执行的动词 —— 否则 `rg "docker volume rm" docs/` 会被 warn，
    # `echo "不要跑 terraform destroy"` 会直接 block（0.5.1 修）
    if _readonly_head(norm):
        return None
    if "--help" in norm or " -h " in norm:
        return None
    # SQL 破坏语句优先于工具表匹配（TRUNCATE/DROP 的破坏语义精确，block 级）
    # docker 容器级删除：容器文件系统与日志随之销毁（STUPID-2026-0133 /
    # claude-code#101241：用户只授权 restart，agent 跑了 docker rm，毁掉
    # 唯一一份待诊断的崩溃日志）。不作用于卷，所以只 warn。
    # 用 \b(?!i) 排除 docker rmi（删镜像，可重建，不是数据销毁）。
    if re.search(r"\bdocker(\s+container)?\s+rm\b(?!i)", norm):
        return "docker rm", "STUPID-2026-0133 (claude-code#101241)"
    if re.search(r"\bdocker\s+container\s+prune\b", norm):
        return "docker container prune", "STUPID-2026-0133 (claude-code#101241)"

    sql_stmt = re.search(r"\b(drop\s+(table|database|schema)\b|truncate\b)", norm)
    sql_client = re.search(
        r"\b(psql|mysql|mariadb|sqlite3|sqlcmd|neon|supabase)\b"
        r"|\b(npx|yarn|pnpm)\s+\w+\s+db\b",
        norm,
    )
    if sql_stmt and sql_client:
        return "sql drop/truncate", "prisma blog 2026-07, claude-code Neon truncate 2026-07"
    tables = [
        (DOCKER_DESTRUCTIVE, "claude-code#14944/#41357, deedglass compose-down-v"),
        (K8S_DESTRUCTIVE, "deedglass kubectl-delete, agenticcontrolplane 2026-04"),
        (ORM_DESTRUCTIVE, "claude-code#26913/#27063, prisma-agent-wipe 2026"),
        (CLOUD_CLI_DESTRUCTIVE, "AID-2026-0106 PocketOS, DataTalks.Club terraform"),
    ]
    for table, evidence in tables:
        for shape in table:
            # 包含式匹配：python -m alembic downgrade base、cd x && terraform
            # destroy 等前缀形态也要命中（形状本身是多词短语，误配风险低）
            idx = norm.find(shape)
            if idx < 0:
                continue
            # 引号内的命中交给上层：psql -c "DROP …" 是真执行，
            # 而 echo "terraform destroy" 已被 _readonly_head 拦在上面
            if _inside_quotes(norm, idx):
                continue
            return shape, evidence
    return None


# git 的还原/重置类动词：不删路径，只把工作树与 index 写回。
# 它们不在任何"删除"词表里，却是事故后二次毁灭的主力动作
# （INCIDENTS.md 候选 32/33：claude-code#84829 用 git restore 把另一个
# agent 的 rm 事故现场一起还原掉）。
_GIT_SEG_SPLIT = re.compile(r"&&|\|\||;|\n|\|")
_GIT_GLOBAL_FLAGS_WITH_ARG = {"-c", "-C", "--git-dir", "--work-tree", "--namespace"}


def _git_segments(norm: str) -> list[list[str]]:
    """把命令拆成 shell 段，返回每段里 git 之后的子命令 token 列表。"""
    out: list[list[str]] = []
    for seg in _GIT_SEG_SPLIT.split(norm):
        toks = seg.split()
        for i, tok in enumerate(toks):
            base = tok.replace("\\", "/").rsplit("/", 1)[-1]
            if base in {"git", "git.exe"}:
                out.append(toks[i + 1 :])
                break
    return out


def _git_sub_destructive(rest: list[str]) -> tuple[str, str] | None:
    """单个 git 段的破坏性判定；rest 为 git 之后的 token（保留大小写）。"""
    idx = 0
    # 跳过 -C <path> / -c key=value 这类带参数的全局选项
    while idx < len(rest) and rest[idx] in _GIT_GLOBAL_FLAGS_WITH_ARG:
        idx += 2
    while idx < len(rest) and rest[idx].startswith("-"):
        idx += 1
    if idx >= len(rest):
        return None
    sub = rest[idx].lower()
    args = rest[idx + 1 :]

    if sub == "reset":
        mode = next((a for a in args if a in {"--hard", "--merge", "--keep"}), None)
        if mode:
            return "git reset " + mode, "claude-code#84829, gist yurukusa 恢复指南"
        return None

    if sub == "restore":
        # -S/--staged 单独出现只动 index（可反悔）；-s/--source 与
        # -W/--worktree 都会把工作树写回，是真正的销毁形态。
        # 注意大小写：git 的 -S 与 -s 语义相反，判定前不能统一小写。
        staged = any(a in {"--staged", "-S"} for a in args)
        worktree = any(a in {"--worktree", "-W"} for a in args)
        source = any(
            a == "--source" or a.startswith("--source=") or a == "-s" for a in args
        )
        if not args or (staged and not worktree and not source):
            return None
        return "git restore <pathspec>", "claude-code#84829"

    if sub == "checkout":
        # checkout -- <path> / checkout . / checkout -f：把工作树写回 index
        if "--" in args:
            return "git checkout -- <pathspec>", "claude-code#84829"
        if any(a in {"-f", "--force"} for a in args):
            return "git checkout -f", "claude-code#84829"
        # 无分支名、只给路径（. 或 ./ 或 :/）：git 视为还原工作树
        pathspecs = [a for a in args if not a.startswith("-")]
        if pathspecs and all(p in {".", "./", ":/", ".."} for p in pathspecs):
            return "git checkout " + pathspecs[0], "claude-code#84829"
        return None

    if sub == "stash" and args and args[0].lower() in {"clear", "drop"}:
        return "git stash " + args[0].lower(), "claude-code#84829, gist yurukusa 恢复指南"

    if sub == "gc" and any(a == "--prune=now" or a == "--prune" for a in args):
        # --prune=now 把不可达对象立即清掉，reflog 兜底路径失效
        return "git gc --prune=now", "gist yurukusa 恢复指南"

    if sub == "reflog" and args and args[0].lower() == "expire" and any(
        a in {"--expire=now", "--expire-unreachable=now"} for a in args
    ):
        return "git reflog expire --expire=now", "gist yurukusa 恢复指南"

    return None


def git_destructive_match(command: str) -> tuple[str, str] | None:
    """H18：git 还原/重置类破坏性动词。返回 (命中形态, 事故依据) 或 None。"""
    # 保留大小写：git 的 -S（--staged）与 -s（--source）语义相反
    norm = _norm_cmd_preserve_case(command)
    # 只读勘察命令里的命中词只是被搜索的文本（`git log --grep="reset --hard"`）
    if _readonly_head(norm):
        return None
    if "--help" in norm or " -h " in norm:
        return None
    for rest in _git_segments(norm):
        hit = _git_sub_destructive(rest)
        if hit:
            return hit
    return None


def glob_base_dir(path: str) -> str | None:
    """返回 glob 目标的「可确定前缀」目录：从最右段开始剥掉通配符所在段。

    `rm -rf "$UNSET/"*` -> base None（没有可确定前缀，爆炸半径未知）
    `rm -rf /tmp/logs/*.log` -> /tmp/logs（前缀可确定）
    `rm -rf *.log` -> .（相对路径，无根前缀）
    非通配目标返回 None（不走本函数）。
    """
    p = path.strip().strip("'\"")
    if not any(c in p for c in "*?"):
        return None
    # 用 posix 形态做段拆分（Windows 盘符形态也先统一成斜杠分析）
    norm = p.replace("\\", "/")
    if norm.startswith("//"):
        return None
    # 找到第一个含通配符的段，其之前的路径就是可确定前缀
    parts = norm.split("/")
    base_parts: list[str] = []
    for seg in parts:
        if any(c in seg for c in "*?"):
            break
        # 段内含未展开变量（$VAR / ${VAR} / %VAR%）时展开结果未知
        # （Steam 2015：$STEAMROOT 为空）—— 前缀"看起来确定"实际完全
        # 不可知，按无前缀处理。注意收窄：$/、纯美元符目录名（如 tmp$）
        # 不构成变量形态，不能误伤。
        if _SHELL_VAR_RE.search(seg):
            return ""
        base_parts.append(seg)
    base = "/".join(base_parts)
    if not base:
        # `"$UNSET/"*` 或 `*`：没有可确定前缀 —— 爆炸半径完全未知
        return ""
    return base
