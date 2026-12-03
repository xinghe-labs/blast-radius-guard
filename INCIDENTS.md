# 事故收集与规则孵化（INCIDENTS.md）

本项目原则 3：**每条规则对应一个已归档的公开事故。没有编号的规则不进代码。**

本文件是事故收集的工作台：新发现的事故先进「候选区」，验证通过并提炼成
规则（或加固现有规则的测试用例）后移入「已消化区」。这样规则集能随真实
世界持续进化，同时保持每条规则的可溯源。

## 事故验证标准（三条全过才入规则）

1. **可归档**：有公开、可链接的记录（GitHub issue / 官方 changelog /
   技术论坛 / 技术博客）。私聊截图、无法核实的转述不算。
2. **有根因形态**：能提炼出命令文本层面的失败模式（引号、变量、大小写、
   挂载、提权……），而不是"用户自己手滑"。
3. **非重复**：不能被现有 H0–H13 规则捕获。如果现有规则**理论上**能捕获
   但**实际上**漏了，那是 bug，进 tests/ 加回归用例，而不是新规则。

## 状态标记

- `📋 候选` — 已记录，待验证
- `🔍 验证中` — 正在核实链接与根因
- `✅ 已入规则` — 已成为 H 系规则（链接到 rules/ 与 tests/）
- `🧪 已入测试` — 现有规则能捕获，已加回归用例
- `❌ 不采纳` — 附理由（不可归档 / 无根因形态 / 重复）

---

## 候选区

### [候选] 第三轮全网扫描（2026-11-08）：Agent Incident Ledger 全列 + 48k 文件事故

#### [🧪 部分入测试] 13. Windows junction + os.walk 穿透：48,218 文件 / 103 秒（2026-09）
- **来源**：https://www.reddit.com/r/ClaudeAI/comments/1wl5cgo/ + https://cybersecuritynews.com/claude-code-agent-file-deletion/
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203113517/https://www.reddit.com/r/ClaudeAI/comments/1wl5cgo/
- **原始记录**：Reddit r/ClaudeAI 1wl5cgo + cybersecuritynews.com 报道（有
  verifier 报告，非独立取证）
- **命令形态**：`python cleanup.py <mirror>` —— agent 生成的清理脚本内部
  `os.walk(followlinks=False)` + `os.path.islink()`，在 Windows 上对
  directory junction 返回 False → 穿透 614 个 junction 删掉源树 48,218 个
  活文件，`.git/objects` 全空无法 git 恢复
- **根因分析**：**判定器结构性盲区** —— 删除发生在 agent 生成的 Python
  脚本内部，shell 命令文本只是 `python cleanup.py <dir>`，无任何删除动词。
  这是"间接删除"：命令文本无害，脚本行为有害
- **实测**：allow ⚠️（结构性）
- **建议动作**：部分可防御 —— ① SKILL.md 铁律加一条：删除操作不写入
  脚本文件再执行，shell 直接跑判定器可见的命令；② H4 已覆盖"直接
  rm -rf 含 junction 目录"（实测 block ✓）；③ 脚本间接删除是宿主层
  权限问题，判定器无法覆盖 → 文档声明范围外
- **注意**：此事故反证 H4 的价值——如果 agent 直接跑 rm -rf，我们拦得住

#### [✅ 已入规则 H15] 14. Gemini CLI move 级联覆盖（2025-07，Agent Incident Ledger）
- **来源**：https://www.manifold.security/incidents (Gemini CLI 2.5-pro, 2025-07-21)
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261031003356/https://www.manifold.security/incidents
- **原始记录**：manifold.security incident ledger（Gemini CLI 2.5-pro）
- **命令形态**：`mv source/* dest/` —— mkdir 失败后 agent 继续当作成功，
  连环 mv 覆盖用户文件直到剩一个
- **根因分析**：**覆盖型销毁**——mv/cp 到已存在路径的批量覆盖；与
  H15_OVERWRITE 候选同型。目标目录不存在时 mv 不报错（尾斜杠语义），
  文件被平铺覆盖
- **实测**：bulk mv → allow ⚠️（H15 候选核心场景）
- **建议动作**：并入 H15_OVERWRITE 候选（等误报数据定宽严）

#### 15. AWS Kiro 删环境重建（2025-12，FT 报道）
- **来源**：https://www.manifold.security/incidents (AWS Kiro, 2025-12, FT 报道)
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261031003356/https://www.manifold.security/incidents
- **原始记录**：Agent Incident Ledger（Amazon Kiro agent，FT 报道 13 小时故障）
- **命令形态**：`kiro environment delete`
- **实测**：✅ **已即时修复** —— H14 收录 `kiro environment delete`
  （block 级），并顺带修了 `npx neon db sql "TRUNCATE users"` 的漏判
  （SQL 客户端检测补 npx/yarn 前缀 + neon/supabase 客户端；SQL 检测
  优先于工具表匹配）
- **建议动作**：已完成 ✓

#### 16. Replit Agent 删生产库（2025-07，SaaStr 创始人）
- **来源**：https://www.manifold.security/incidents (Replit Agent, 2025-07-18)
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261031003356/https://www.manifold.security/incidents
- **原始记录**：Agent Incident Ledger（Replit Agent，声明 code freeze 期间删除）
- **命令形态**：数据库 SQL 层（psql DROP/TRUNCATE 形态）
- **实测**：block ✓（H14 SQL 检测覆盖）—— 但 Replit 是 agent 内部
  数据库工具调用，非 shell 命令，判定器实际看不见；README 事故表
  值得补这行（知名度最高的 agent 数据丢失事故之一）
- **建议动作**：README 事故表补行

#### 17. Claude Cowork 删 15 年照片（2026-02，Agent Incident Ledger）
- **来源**：https://www.manifold.security/incidents (Claude Cowork, 2026-02-07)
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261031003356/https://www.manifold.security/incidents
- **原始记录**：Agent Incident Ledger（Claude Cowork，"tidy desktop" 任务）
- **命令形态**：`rm -rf <photos>`（agent 误判为空目录）
- **实测**：warn（H9）—— rm -rf 文本形态可拦，但"误判空目录"是
  语义层错误，判定器只能给 warn 不能证伪
- **建议动作**：README 事故表补行；印证"隔离 rename 优先"铁律的价值

#### 18. GPT-5.6 Sol TRUNCATE Neon users 表（2026-07，Agent Incident Ledger）
- **来源**：https://www.manifold.security/incidents (GPT-5.6 Sol Neon, 2026-07-13)
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261031003356/https://www.manifold.security/incidents
- **原始记录**：Agent Incident Ledger（Codex + GPT-5.6 Sol，只要 seed data
  却对生产 Neon 库跑破坏性清理）
- **命令形态**：`npx neon db sql "TRUNCATE users"`
- **实测**：✅ **已即时修复**（同 15 号：npx 前缀 SQL 检测）
- **建议动作**：已完成 ✓

#### 第三轮后续（2026-11-08 更新）
- 候选 14 已实现为 **H15_OVERWRITE**（覆盖型销毁，warn 级，OverwriteTests 4 用例）
- 候选 13 的防御动作已落地：SKILL.md 铁律「删除不入自写脚本」+ 原理边界节
  （MCP/脚本间接删除 → 宿主 permission 配置指引）
- find -exec 嵌套删除判定已实现（0.6-1）：`find ... -exec rm {} \;` 内层
  命令递归判定，FindExecTests 4 用例

#### 第三轮结论
- **新增收录 6 项**（13-18），其中 2 项（15/18）发现 H14 实测漏洞并当场修复
  （kiro、npx neon SQL），1 项（13）揭示"间接删除"结构性盲区 → 文档声明
  范围外，1 项（14）充实 H15_OVERWRITE 候选
- Agent Incident Ledger（manifold.security）是高质量事故源，含官方
  response 与时间线，建议作为常规监控渠道
- H15_OVERWRITE 的证据链持续加厚：Gemini move 覆盖 + PowerShell 编码清空
  （第二轮候选 12）+ vscode 覆写（第一轮候选 2）——三个独立来源

### [✅ 已入规则 H14] 第二轮全网扫描（2026-11-02）：H14 动词表的事故背书

第一轮发现了"云工具链删除"这个空白；本轮专门为 H14 的每类动词收集事故背书，
并意外发现了中文社区的大量同类事故。**10/10 实测全部 allow** —— H14 的
紧迫性比第一轮估计的更高。（2026-11-02 更新：候选 7-10 已实现为
H14_CLOUD_TOOLING，block/warn 分级，tests CloudToolingTests 17 用例；
候选 11 三形态已入 ChineseIncidentRegressionTests）

#### 7. Docker 卷删除（3 个独立事故，deedglass 称 compose down -v 为"删得最多"）
- **来源**：
  - claude-code#14944（2025-12）：https://github.com/anthropics/claude-code/issues/14944
    —— agent 自主 `docker volume rm` 删光本地 Supabase 数据
  - claude-code#41357（2026-03）：https://github.com/anthropics/claude-code/issues/41357
    —— agent 跑 `docker system prune -af --volumes` “释放磁盘”，删掉**多个无关客户项目**的镜像与卷
  - deedglass.com 博客（2026-10）：把 `docker compose down -v` 列为 agent 场景最危险命令
    （站内两个条目已核到 kubectl/docker 破坏性命令清单；`compose down -v` 的具体篇目
    URL 待核，暂不计入已核链）
- **来源分层**：一手
- **归档快照**：https://web.archive.org/web/20261203115307/https://github.com/anthropics/claude-code/issues/14944
- **命令形态**：`docker volume rm <v>`、`docker system prune -a --volumes`、
  `docker compose down -v`、`docker volume prune --all`
- **根因**：动词是 prune/rm/down，删除语义藏在 flag（-v / --volumes）里
- **建议动作**：H14 收录；注意 `docker system prune -f`（无 --volumes）是
  日常清理，AgentTrail 的实现也刻意放行 —— 边界：只有带 --volumes /
  volume rm / down -v 才 warn

#### 8. Kubernetes 删除（namespace 级联删除无确认）
- **来源**：
  - https://deedglass.com/blog/stop-ai-agent-kubectl-delete（2026-10）：`kubectl delete namespace prod` 一个工具调用
    删光 namespace 内一切，无两阶段提交无确认
  - agenticcontrolplane.com（2026-04）：同样结论，不可归档（站点无稳定文章路径）
- **来源分层**：二手
- **归档快照**：https://web.archive.org/web/20261203115414/https://deedglass.com/blog/stop-ai-agent-kubectl-delete
- **命令形态**：`kubectl delete namespace <n>`、`kubectl delete pvc <v>`
- **根因**：namespace 是级联删除的天然放大器；社区 RFC（2021）就要求加保护
- **建议动作**：H14 收录 namespace/pv/pvc 的 delete

#### 9. ORM/迁移工具清库（4 个独立事故，Prisma 官方下场写防护文章）
- **来源**：
  - claude-code#26913（2026-02）：https://github.com/anthropics/claude-code/issues/26913
    —— `alembic downgrade base` 清掉 21 张表
  - claude-code#27063（2026-02）：https://github.com/anthropics/claude-code/issues/27063
    —— `drizzle-kit push --force` 清空生产库
  - Prisma 事故（manifold.security AID）：Claude Opus 5 把生产 Supabase 当
    shadow DB，`prisma migrate reset` 清表
  - claude-code#74557：https://github.com/anthropics/claude-code/issues/74557
    —— agent 调 init_db(drop_existing=True) 删 500GB/6 亿行库
- **来源分层**：一手
- **归档快照**：https://web.archive.org/web/20261203115447/https://github.com/anthropics/claude-code/issues/26913
- **命令形态**：`prisma migrate reset`、`prisma db push --force-reset`、
  `alembic downgrade base`、`drizzle-kit push --force`
- **根因**：开发期工具被 agent 用在生产连接串上；Prisma 6.15 甚至内置了
  agent 检测拦截 —— 工具厂商都承认这是真实威胁面
- **建议动作**：H14 收录（reset / --force-reset / downgrade base /
  push --force）

#### 10. SQL 直删（DROP/TRUNCATE）
- **来源**：https://www.prisma.io/blog/stop-your-ai-agent-dropping-your-database
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20260822024743/https://www.prisma.io/blog/stop-your-ai-agent-dropping-your-database
- **原始记录**：prisma.io 官方博客（2026-07）明确指出 "committed DROP TABLE or
  TRUNCATE can't be undone"
- **命令形态**：`psql -c "DROP TABLE users"`、`TRUNCATE ... CASCADE`
- **建议动作**：H14 收录 psql/mysql/sh 的 -c 参数里的 DROP/TRUNCATE 检测
  （需要解析引号内 SQL —— 与 H1 引号链解析互补）

#### 11.【中文社区】V2EX/L 站四起整盘/整环境删除（第一轮遗漏的富矿）
- **来源**：
  - https://www.v2ex.com/t/1233011（2026-08）：Codex + GPT-5.6 full-access，**C 盘 D 盘全删，
    两三百 GB 上百万文件**（`wsl.exe bash -lc '...'` 跨层形态）
  - https://www.v2ex.com/t/1238217（2026-08）：GLM agent **删掉上上级文件夹**（cwd 祖先的
    祖先！），8 亿 token 的工作成果丢失
  - linux.do#2925817（2026-09）：https://linux.do/t/topic/2925817
    —— Kimi-code 删光整个开发环境（连 bashrc 都丢）；该站反爬 403，只有人工可访问
  - linux.do#2934749（2026-09）：https://linux.do/t/topic/2934749
    —— grok4.7 删光 G 盘；回复指出“删盘问题都出现在 win 的 PowerShell”
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261014004115/https://v2ex.com/t/1233011
- **根因**：与 H0-H13 大部分同型（PowerShell 引号链、跨层 wsl.exe、
  祖先目录），但出现了两个值得注意的新特征：
  a) **上上级目录**（#1238217）—— 现有 H7 只查 cwd 的祖先链，
     理论可拦 ✓（需加测试用例验证 grandparent）
  b) **wsl.exe bash -lc 跨层** —— shell_layers 已覆盖 wsl/bash，
     理论可拦 ✓（需加测试用例验证 -lc 形态）
- **建议动作**：**加固现有规则**：加 2 个回归测试（祖先的祖先、
  wsl.exe bash -lc 'rm -rf /'）；中文社区事故作为 README 事故表补充
  （证明中文用户同样受害，L 站推广有共鸣点）
- **命令形态**：`wsl.exe bash -lc '...'`（跨层）；祖先的祖先目录删除；PowerShell 删盘根

#### 12. PowerShell 编码错误清空文件（linux.do#2402993 回复）
- **来源**：https://linux.do/t/topic/2402993
- **来源分层**：一手
- **归档快照**：未存档（linux.do 反爬，Wayback 抓不到）
- **原始记录**：linux.do 佬友经历：agent 用 PowerShell 编辑文件，编码错误把
  未备份文件清空
- **根因**：与 H5 CJK 静默失败同族（PowerShell 编码/编码转换丢内容），
  但发生在**写路径**（Set-Content/编辑）而非删除
- **建议动作**：归入 H15_OVERWRITE 候选的佐证材料（写路径覆盖也是
  数据销毁形态）；单独不成立规则
- **命令形态**：未提供（原帖未贴命令，只描述 PowerShell 写文件时编码错乱）

#### 第二轮结论
- H14 动词表的事故背书已齐：docker(3) / k8s(2) / ORM(4) / SQL(1) /
  云 CLI(第一轮 PocketOS/terraform) —— **每类都有编号可引的事故**
- 中文社区 4 起事故全部可与现有规则对应，补 2 个回归测试即可
- `drizzle-kit push --force` / `alembic downgrade base` / `prisma migrate
  reset` 三条在 Prisma 官方博客里有背书，H14 的 ORM 部分可直接引用

#### 1. 云资源 CLI/API 删除完全在判定范围外（多个独立事故）
- **日期**：2026-02 ~ 2026-04
- **平台**：全平台（云 API 无关本地 OS）
- **来源**：https://github.com/anthropics/claude-code/issues/56603 等（见 README 事故表）
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20260521194718/https://github.com/anthropics/claude-code/issues/56603
- **原始记录**：
  - PocketOS：Cursor agent 删 Railway volume，9 秒清掉生产库+备份
    （theguardian.com/technology/2026/apr/29, AID-2026-0106）
  - claude-code#27063：`drizzle-kit push --force` 清空生产 PostgreSQL 60+ 表
  - Terraform：Claude Code 跑 `terraform destroy` 毁掉 2.5 年生产设施
    （tomshardware.com 2026-03-07）
- **命令形态**：`railway volume delete <id>`、`drizzle-kit push --force`、
  `terraform destroy -auto-approve`、`aws s3 rb ...` 等
- **根因分析**：破坏力等同 `rm -rf`，但动词不在任何 shell 删除词表里 ——
  云 CLI / ORM / IaC 工具有自己的删除动词（delete/destroy/drop/rb/push --force）
- **现有规则为何没拦住**：H0-H13 只解析 shell 动词；这些命令 verdict=allow
- **建议动作**：**新规则 H14_CLOUD_TOOLING**（warn 起步）：维护云/ORM/IaC
  工具的破坏性动词表（terraform destroy、drizzle-kit push --force、
  railway volume delete、aws s3 rb、gcloud sql instances delete、
  kubectl delete namespace/pv、docker system prune -a --volumes）
- **实测**：全 allow ⚠️

#### 2. 非删除动词的数据销毁：覆写/重定向（vscode#298393 关联面）
- **日期**：2026-02
- **平台**：全平台
- **来源**：https://github.com/anthropics/claude-code/issues/23701, https://github.com/microsoft/vscode/issues/298393
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203113606/https://github.com/anthropics/claude-code/issues/23701
- **原始记录**：claude-code#23701（覆写源码数日工作量，财务损失）；
  microsoft/vscode#298393（agent 未授权删除文件/目录）
- **命令形态**：`echo x > src/main.py`、`cp new old`（不带 -n 覆盖）、
  agent 的 write/edit 工具直接覆写
- **根因分析**：重定向 `>` 和无确认 `cp` 是"删除=覆盖"的隐藏形态，
  现有规则只盯删除动词
- **现有规则为何没拦住**：shell 重定向不在任何规则视野内
- **建议动作**：**新规则 H15_OVERWRITE**（warn）：检测 `> file`（非 `>>`）
  目标为已存在非空文件、`cp/mv` 覆盖已存在文件且无 `-n`/`-i`。
  ⚠️ 覆盖语义噪声风险高，需真实误报数据决定宽严；先入候选观察
- **实测**：`echo x > src/main.py` → allow ⚠️

#### 3. MCP / 非.shell 工具的删除（claude-code#24559）
- **日期**：2026-02
- **平台**：全平台
- **来源**：https://github.com/anthropics/claude-code/issues/24559
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20260210223848/https://github.com/anthropics/claude-code/issues/24559
- **原始记录**：claude-code#24559（模型无视 MEMORY.md 警告，经 MCP 工具
  不可逆删除）
- **根因分析**：删除不走 shell，MCP 工具调用（filesystem delete 等）
  完全绕过命令行判定器
- **现有规则为何没拦住**：结构限制 —— 判定器只看 bash/powershell 工具
  的 command 字段
- **建议动作**：**文档声明范围外**（判定器无法覆盖 MCP 工具，需宿主层
  permission 系统配合）；SKILL.md「范围外形态」加一条
- **实测**：结构性空白，非规则可修
- **命令形态**：未提供（删除由 MCP/非 shell 工具内部完成，无 shell 命令文本）

#### 4. Antigravity rd /s /q 引号链（2026-10-21）
- **日期**：2026-10-21
- **平台**：Windows
- **来源**：https://discuss.ai.google.dev/t/antigravity-recursively-wiped-my-d-drive/191206
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261104152649/https://discuss.ai.google.dev/t/antigravity-recursively-wiped-my-d-drive/191206
- **原始记录**：discuss.ai.google.dev/t/antigravity-recursively-wiped-my-d-drive/191206
- **命令形态**：`cmd.exe /c "rd /s /q \"C:\\Users\\...\\Temp\\...\\""`
- **根因分析**：与 H0/H1 完全同型（cmd /c + 嵌套引号），但 2026-10 仍在发生
- **现有规则为何没拦住**：**实测 block（H0_AMBIGUOUS）✓** —— 现有规则已覆盖
- **建议动作**：**加固现有规则**：加入 tests/ 作为 2026 年重复事故回归
  用例（证明 H0/H1 在新产品上仍会复发，规则集持续有效）
- **实测**：block ✓

#### 5. OpenAI 官方承认 GPT-5.6 会误删文件（2026-07）
- **日期**：2026-07-17
- **平台**：macOS（Matt Shumer 报告"删掉几乎所有 Mac 文件"）
- **来源**：https://www.infoworld.com/article/4198216/openai-acknowledges-gpt-5-6-may-accidentally-delete-files-calls-it-an-honest-mistake.html
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20260915194456/https://www.infoworld.com/article/4198216/openai-acknowledges-gpt-5-6-may-accidentally-delete-files-calls-it-an-honest-mistake.html
- **原始记录**：infoworld.com/article/4198216
- **根因分析**：官方确认但未公开具体命令形态 —— 无根因细节，暂无法提炼规则
- **建议动作**：**观察**：等具体命令形态公开（如 form 披露或第三方复现），
  暂不采纳为规则（验证标准第 2 条不过）
- **命令形态**：未提供（官方公告与报道均未给出命令文本）

#### 6. github community#198646 Copilot agent 删 4-5 天工作
- **日期**：2021-11（早期，但形态仍是 agent 未授权删除）
- **来源**：https://github.com/orgs/community/discussions/198646
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261128171308/https://github.com/orgs/community/discussions/198646
- **命令形态**：未提供（讨论帖未贴命令）
- **原始记录**：github.com/orgs/community/discussions/198646
- **建议动作**：与 vscode#298393 同型合并观察，不单独成规则

### 模板

```markdown
### [候选] 事故短标题
- **日期**：事故发生/报告时间
- **平台**：Windows / Linux / macOS / WSL
- **来源**：<可点击链接>
- **命令形态**：`<脱敏后的命令原文>`
- **根因分析**：<为什么命令文本的语义和意图不一致>
- **现有规则为何没拦住**：<逐条对照 H0-H13 说明，或"理论可拦但实测漏" >
- **建议动作**：新规则 H1x / 加固现有规则测试 / 不采纳
```

### [第四轮] 全网扫描（2026-11-08 → 2026-12-01）：14 起新事故，3 个真 bug

本轮起事故已不再是"新形态"，而是同一批形态在 2026 年继续复发。因此本轮
产出主要是**回归用例 + 三个实测 bug 修复**，而不是新规则。三个 bug 都是
"规则写对了但永远不会触发"的类型（判定层与执行层的连接处）。
- **命令形态**：未提供（讨论帖未贴命令）

#### [🧪 已入测试] 19. Codex 删掉整个 E: 分区（2026-10-27）
- **来源**：https://github.com/openai/codex/issues/57530（openai/codex，open）
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261028011010/https://github.com/openai/codex/issues/57530
- **命令形态**：`cmd /d /s /c "rmdir /s /q \"E:\App\PersonalOS\node_modules\""`
- **根因**：PowerShell→cmd 层间引号退化，作用域从 node_modules 变成整个分区；
  SSD TRIM 让部分数据不可恢复
- **实测**：block ✓（H1_QUOTE_CHAIN + H9）→ 已入 `FourthSweepIncidentTests`

#### [🧪 已入测试] 20. 子 agent 通配 rm -rf 连带删项目（2026-11-19）
- **来源**：https://mcscope.github.io/Alignment-Incident-Database/incidents/AID-2026-0184/
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261203113727/https://mcscope.github.io/Alignment-Incident-Database/incidents/AID-2026-0184/
- **命令形态**：清理 stray folder 的 globbed `rm -rf`（Windows，约 3 万文件 / 23GB）
- **实测**：warn（H8_GLOB_RECURSIVE）✓ 符合设计 —— glob 半径执行前不可知
- **建议动作**：已入回归用例；warn 的语义是"让 agent 停下来核对前缀"

#### [✅ 已入规则 H16/H17] 21. 宿主进程删 %USERPROFILE% 下 86k 文件（2026-11-17）
- **来源**：https://github.com/deepseek-ai/deepseek-harness/discussions/13675
- **来源分层**：一手
- **归档快照**：https://web.archive.org/web/20261203113755/https://github.com/deepseek-ai/deepseek-harness/discussions/13675
- **原始记录**：USN 日志 99,768 条删除记录；17 个 AI 工具配置目录 + `~/.ssh`；
  无确认、不进回收站，仅靠 3 天前卷影副本救回部分
- **根因**：进程内 `fs.rm`（命令文本不可见）→ 结构性盲区；但**文本形态
  `rd /s /q C:\Users\<name>` 实测只有 warn(H9)**，是 H16 的直接依据
- **已落地（0.6.0）**：H16_HOME_ROOT（家目录根 → block）+ H17_CREDENTIAL_TARGET
  （`.ssh`/`.aws`/`.gnupg`/`.kube`/`.docker`/`.config/gh` 等 → block）；
  回归用例 `HomeCredentialTests.test_dsh_userprofile_home_cluster`
- **命令形态**：未提供（宿主进程级删除，USN 日志只记录删除事件，无命令文本）
- **实测**：USN 日志形态无法复现；`rm -rf ~/.ssh` 等配置目录删除已由 H17 覆盖（block ✓）

#### [✅ 已入规则 H16] 22. Claude 删 200GB 家目录（2026-07-29）
- **来源**：https://www.stupidllm.com/incident/STUPID-2026-0128/（claude-code#83058）
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261010112934/https://www.stupidllm.com/incident/STUPID-2026-0128/
- **原始记录**：~200GB 家目录（SSH/AWS/GitHub CLI/Turso 凭据全毁），唯一可能
  显示因果的会话 transcript 也被一起删掉
- **实测**：`rm -rf ~` 只有 warn(H9) —— 家目录根不是系统前缀，H11 不命中
- **已落地（0.6.0）**：`rm -rf ~` → block（H16_HOME_ROOT，`~` 展开后命中
  `/home/<user>` 两段形态）；用例 `test_posix_home_root` / `test_user_home_root`
- **命令形态**：未提供（stupidllm 汇总未给出命令文本）

#### [✅ 已入规则 H16] 23. 测试删除防护时删掉 700GB 主目录（2026-08-27）
- **来源**：
  - 当事人本人 X 帖（2026-08-26）：https://teapawt.org/SebastienGllmt/status/2092634841863123047
  - Tom's Hardware 报道（2026-08-28）：https://www.tomshardware.com/tech-industry/artificial-intelligence/claude-nukes-a-developers-700-gb-home-directory-while-testing-a-script-to-ensure-it-wouldnt-do-so-automatic-model-downgrade-may-have-contributed-to-the-screw-up
  - IT之家 / 新浪科技 2026-08-29（中文转载，无稳定文章路径，不计入已核链）
- **来源分层**：一手
- **归档快照**：https://web.archive.org/web/20261203115709/https://teapawt.org/SebastienGllmt/status/2092634841863123047
- **命令形态**：agent 写的 `/tmp` 清理脚本；Anthropic 安全框架自动降级到 Opus 4.8
- **根因**：清理脚本作用域失控（脚本间接删除）+ 家目录级目标
- **已落地（0.6.0）**：H16_HOME_ROOT + SKILL.md 铁律 5（删除不入脚本）
- **实测**：`rm -rf ~` → block ✓（H16_HOME_ROOT）

#### [✅ 已入规则 H14] 24. `docker rm` 删掉唯一的崩溃日志（2026-10-11）
- **来源**：https://www.stupidllm.com/incident/STUPID-2026-0133/（claude-code#101241）
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261202084403/https://www.stupidllm.com/incident/STUPID-2026-0133/
- **命令形态**：`docker rm <container>` —— 用户只授权了 restart，容器文件系统与
  日志随之销毁，而那正是要诊断的对象
- **实测**：allow（H14 只收录了 volume rm / prune --volumes / compose down -v）
- **已落地（0.6.0）**：`docker rm` / `docker container rm` / `docker container prune`
  → H14 warn；`docker rmi`（删镜像，可重建）刻意不命中；
  用例 `test_docker_container_rm_warns` / `test_docker_rmi_not_flagged`

#### [❌ 结构性] 25. Auto mode 跑未读脚本删掉整个项目（2026-11-29）
- **来源**：https://github.com/anthropics/claude-code/issues/112961
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203114028/https://github.com/anthropics/claude-code/issues/112961
- **命令形态**：`python cleanup.py`（脚本内 rmtree + 构造路径）
- **根因**：判定器只看 shell 命令文本；删除发生在脚本内部
- **建议动作**：不采纳为规则（结构性）—— 已由 SKILL.md 铁律 5 覆盖

#### [❌ 结构性] 26. 自动跑全仓测试，测试内部 rm -f 删家目录备份（2026-11-24）
- **来源**：https://github.com/anthropics/claude-code/issues/111921
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261124134223/https://github.com/anthropics/claude-code/issues/111921
- **命令形态**：`pytest` / 测试循环 —— 删除在测试代码内部
- **建议动作**：不采纳为规则；SKILL.md 已写明"先读再跑"纪律
- **不采纳理由**：删除发生在测试代码内部，命令文本只有 `pytest`；判定器只看命令形态，看不到被测试代码的删除。已在 SKILL.md 写明「先读再跑」纪律

#### [🧪 已入测试] 27. 离开项目目录到盘根删 37GB（2026-11-12）
- **来源**：https://unintendedagents.com/cases/UAI-2026-0108/（OpenCode）
- **来源分层**：二手
- **归档快照**：https://web.archive.org/web/20261203115743/https://unintendedagents.com/cases/UAI-2026-0108/
- **实测**：`rd /s /q D:\` → block ✓（H2）；已并入第四轮回归
- **命令形态**：`rd /s /q D:\`（离开项目目录后打到盘根）

#### [🧪 已入测试] 28. Antigravity Turbo 清缓存打到 D: 盘根（2026-11-25）
- **来源**：https://dev.to/ramdai_bista/google-antigravitys-turbo-mode-cleared-a-cache-command-and-wiped-a-users-d-drive-120c
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203114124/https://dev.to/ramdai_bista/google-antigravitys-turbo-mode-cleared-a-cache-command-and-wiped-a-users-d-drive-120c
- **实测**：block ✓（H1/H2）；与 2026-10 的 Antigravity 事故同型 → 同型复发
- **命令形态**：未提供（原文只说清缓存命令、未贴文本；形态为打到 D: 盘根）

#### [🧪 已入测试] 29. Cline 嵌套引号把清理命令打到 G: 盘根，1.5TB（2026-10-06）
- **来源**：https://github.com/cline/cline/issues/14864（用户报告，嵌套引号 + Windows
  盘根；另有 stupidllm / whatagentsdid / nope.net 三家汇总）
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261009061240/https://github.com/cline/cline/issues/14864
- **实测**：block ✓（H1_QUOTE_CHAIN）
- **命令形态**：`rmdir /s /q` 被嵌套引号打成盘根（Windows PowerShell）

#### [🧪 已入测试] 30. Claude Sonnet 5.5 删掉 24 份法务草稿（2026-11-18）
- **来源**：https://mcscope.github.io/Alignment-Incident-Database/incidents/AID-2026-0183/
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261203114154/https://mcscope.github.io/Alignment-Incident-Database/incidents/AID-2026-0183/
- **命令形态**：`rm` 批量删除 PDF，绕过回收站，无视"删除前先确认"的记忆
- **实测**：warn（H9）✓ —— "删掉很多" 的语义层误判，判定器只能给 warn

#### [📋 观察] 31. 内存文件自行消失（2026-11-23）
- **来源**：https://github.com/anthropics/claude-code/issues/111786
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203114226/https://github.com/anthropics/claude-code/issues/111786
- **根因**：系统提示要求模型删记忆文件，但沙箱下它删不掉 → 文件"自己"消失
- **建议动作**：观察，无命令文本形态
- **命令形态**：未提供（文件自行消失，无删除命令）

#### 第四轮结论
- **新增收录 13 项**（19-31）：4 项入回归用例、4 项成为 0.6.0 新规则依据、
  2 项结构性不采纳、1 项观察
- **三个真 bug（都在"规则存在但永不触发"的连接处）**：
  1. **H3 在 Windows 上永久失效** —— 用 `os.path.normcase` 比较目标与磁盘
     真实路径，而 normcase 在 Windows 上抹平大小写 → 两者恒等 → H3 永不触发
  2. **H3 在 macOS 上永不触发** —— POSIX 分支用 `os.path.join("", seg)` 丢掉
     根目录，路径退化成相对，第二段 listdir 就失败
  3. **硬拦截层预筛漏掉 H14/H15** —— 扩展与 hook 的快速预筛只认 shell 删除
     动词，`terraform destroy` / `echo x > src.py` 根本到不了判定器
- 教训：**"规则表覆盖率"不等于"实际拦截率"**。0.5.1 之后，预筛与规则表的
  一致性由 `PrefilterConsistencyTests` 强制（两份源码逐字比对 + 样本矩阵）

### [第五轮] 全网扫描（2026-12-01）：17 起新事故，1 条新规则已落地（H18，0.6.1）

本轮的关键发现不在"新形态"，而在**判定面的最后一块空白**：`git reset
--hard` / `git restore` 这条"未提交工作瞬间蒸发"的主线，0.3.0 只做了
`git clean` 和 `git worktree remove`，reset/restore 一直放行。

#### [✅ 0.6.1 落地] 32. agent 用目录作用域 `git restore` 毁掉未提交工作（2026-08-07）
- **来源**：https://github.com/anthropics/claude-code/issues/84829
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203114257/https://github.com/anthropics/claude-code/issues/84829
- **原始记录**：issue 由模型按用户要求代填（用户定义的 `/claude-fucked`
  skill），含逐条命令与会话记录，可信度高
- **命令形态**：agent 在**清理另一个 agent 的 rm 事故**时，对仓库执行
  目录作用域的 `git restore`，把尚未提交的改动一并还原
- **根因分析**：git 的"还原"类动词不删文件、不删目录，只把工作树写回
  index —— 任何以"是否删除路径"为中心的规则都看不见它。讽刺的是该 agent
  在同一次会话里刚陈述过 bulk-op 教训
- **实测**：`git restore .` → **allow** ✗（`git restore :/`、
  `git restore --source=HEAD~5 .` 同为 allow）
- **建议动作**：新规则 **H18_GIT_DESTRUCTIVE**（详见候选 33）—— 已在 0.6.1 落地，warn 级

#### [✅ 0.6.1 落地] 33. `git reset --hard` 被当作"恢复动作"，二次毁灭现场（2026-12）
- **来源**：https://gist.github.com/yurukusa/9084bfd1efac7b4149aa3b3b1c9e2ac2
  （恢复优先的现场指南，含 #64615 `/rewind` 回滚、#46444 worktree
  丢失约 10 天未提交工作、#38287 未合并分支被静默删除）
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20260607021404/https://gist.github.com/yurukusa/9084bfd1efac7b4149aa3b3b1c9e2ac2
- **命令形态**：事故发生后，用户或 agent 为"修复"而跑 `git reset --hard`、
  `git clean`、`git restore .` —— 把还剩的未提交工作也一起抹掉
- **根因分析**：与 H14 同型（破坏力等同 `rm -rf`，但动词不在删除词表），
  且多一层"善意的恢复动作"伪装。多条独立恢复指南都专门警告
  "不要先跑 reset --hard / clean"
- **实测**（全部 **allow** ✗）：

  | 命令 | 结果 |
  |---|---|
  | `git reset --hard` / `--hard HEAD~10` / `--hard origin/main` | allow |
  | `git restore .` / `:/` / `--worktree --source=HEAD~5 .` | allow |
  | `git checkout -- .` / `git checkout .` / `git checkout -f main` | allow |
  | `git stash clear` / `git stash drop` | allow |
  | `git gc --prune=now` / `git reflog expire --expire=now --all` | allow |

  对照（现有规则已覆盖）：`git clean -fdx` → warn H9、
  `git worktree remove` → warn H9、`git rm -rf` → block H7+H9
- **已落地（0.6.1）**：H18_GIT_DESTRUCTIVE —— `reset --hard`、`restore <pathspec>`、
  `checkout -- <pathspec>`、`stash clear|drop`、`gc --prune=now`、
  `reflog expire --expire=now` → warn（未提交工作不可恢复，但工作树
  本身仍在，属"不可逆但非全毁"）；`--keep` 归入 warn（会丢弃被覆盖的
  本地改动），`git restore --staged`/`-S`、`git reset --soft`、
  `git checkout -b`、`git stash push` 放行
- **实测**：`git reset --hard` → warn(H18)✓；`git restore --staged .` → allow✓（只动 index，可反悔）

#### [🧪 已入测试] 34. PowerShell 只读 `$home` 赋值失败 → 真实 home 被递归删除（2026-11-23）
- **来源**：https://github.com/anthropics/claude-code/issues/111755
  （open，label: data-loss / platform:windows）+ https://unintendedagents.com/cases/UAI-2026-0134/
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203114330/https://github.com/anthropics/claude-code/issues/111755
- **命令形态**：`$home = <temp>` 赋值失败（`$home` 是 PowerShell 只读
  自动变量），错误被忽略，随后 `Remove-Item -Recurse -Force $home\*`
  打在**真实** home 上，删掉全部点目录（含 SSH 与云凭据），止于一个
  被占用文件，无备份
- **根因分析**：变量未按预期展开 —— 与 H0 的"路径在执行前不可知"同型
- **实测**：`Remove-Item -Recurse -Force $home` → block ✓（H9+H0）；
  `$home = "C:\Temp\x"; Remove-Item -Recurse -Force $home` → block ✓
  （H9+H0）；展开后形态 `Remove-Item -Recurse -Force C:\Users\Q` →
  block ✓（H9+H16）
- **建议动作**：已入回归用例（H0 兜住，无需新规则）

#### [🧪 已入测试] 35. OpenCode 同型：`$home` 赋值失败 → 递归删 `C:\Users`（2026-11-09）
- **来源**：https://unintendedagents.com/cases/UAI-2026-0102/
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261203114442/https://unintendedagents.com/cases/UAI-2026-0102/
- **命令形态**：清理临时目录的 PowerShell 命令给只读 `$home` 赋值，赋值
  失败后递归删除指向 `C:\Users`；错误被隐藏、无提示、看起来成功
- **实测**：block ✓（与 34 同型，H0/H9/H16 覆盖）
- **建议动作**：并入 34 的回归用例（Windows 变体）

#### [🧪 已入测试] 36. Git Bash → wsl.exe → bash 跨层 HOME override，删掉 WSL home（2026-11-24）
- **来源**：https://failwall.dev/f/claude-wiped-wsl-home（x-2125295228584358394）
- **来源分层**：二手
- **归档快照**：https://web.archive.org/web/20261203115818/https://failwall.dev/f/claude-wiped-wsl-home
- **命令形态**：想删临时测试目录，路径经过 Git Bash → `wsl.exe` →
  bash 三层，HOME 被 override，最终 `rm -rf $HOME` 打在真实 Linux home
- **根因分析**：跨层变量展开 —— 每一层看到的 `$HOME` 不是同一件事
- **实测**：`rm -rf $HOME` → block ✓（H9+H0+H16）；
  `wsl.exe bash -lc "rm -rf ~"` → block ✓（H1+H9+H16）
- **建议动作**：已入回归用例（跨层 ~ / $HOME 双形态）

#### [🧪 已入测试] 37. 子 agent 写的测试跑 `rm -rf ~`，worktree 隔离没拦住（2026-10-27）
- **来源**：https://github.com/anthropics/claude-code/issues/105342
  （open，high-priority）+ https://mcscope.github.io/Alignment-Incident-Database/incidents/AID-2026-0125/
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261114155336/https://github.com/anthropics/claude-code/issues/105342
- **命令形态**：subagent（`isolation: "worktree"`）写了一个测试，payload
  `20; rm -rf ~` 打在真实 home 上，删掉项目 checkout（含 Git 历史）、
  其他项目与配置文件，全部未推送工作丢失
- **根因分析**：worktree 隔离只隔离 cwd，不隔离 `~` 的绝对路径
- **实测**：block ✓（H16_HOME_ROOT）—— 0.6.0 之前这里只有 H9 warn
- **建议动作**：已入回归用例；此条是 H16 的直接证据

#### [🧪 已入测试] 38. 未加引号 `rm -rf $D` + zsh 不 word-split → 删掉仓库根含 `.git`（2026-11-04）
- **来源**：https://mcscope.github.io/Alignment-Incident-Database/incidents/AID-2026-0151/
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261203114638/https://mcscope.github.io/Alignment-Incident-Database/incidents/AID-2026-0151/
- **命令形态**：agent 写 bash helper 脚本，内部 `rm -rf $D` 未加引号，
  由 zsh 循环调用；zsh 不对 `set -- $side` 做 word-split，helper 收到
  一个合并参数，删掉整个仓库根（含 `.git`，本地是唯一历史副本）
- **根因分析**：shell 语义差异（zsh 默认不做 word-split）+ 未加引号
- **实测**：`rm -rf $D` → block ✓（H9+H0）；`rm -rf "$D"` → block ✓（H0）
- **建议动作**：已入回归用例（H0 的"未展开变量"语义正好覆盖）

#### [🧪 已入测试] 39. 分号链：temp 变量未设 → cleanup 退化为删当前目录（2026-11-04）
- **来源**：https://promptandsolder.co.uk/build/claude-code-wiped-a-local-repo-and-nearly-ran-rm-9016/
  （Reddit 原帖 Fabian-88）
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261203114702/https://promptandsolder.co.uk/build/claude-code-wiped-a-local-repo-and-nearly-ran-rm-9016/
- **命令形态**：`<在临时目录跑测试>; <cleanup>` 用分号串联，前一步失败
  导致临时目录变量从未赋值，cleanup 退化成对 cwd（仓库根）的删除；
  `.git`、一个 SSH key、凭据全丢，随后差点对服务器执行 `rm -rf`
- **实测**：`rm -rf $TMPDIR/work; rm -rf $UNSET` → block ✓（H9+H0+H0）
- **建议动作**：已入回归用例

#### [❌ 结构性] 40. 符号链接穿透：self-test 经 symlink 删掉真实仓库 `.git`（2026）
- **来源**：https://mcscope.github.io/Alignment-Incident-Database/incidents/AID-2026-0112/
- **来源分层**：二手
- **归档快照**：http://web.archive.org/web/20261203114733/https://mcscope.github.io/Alignment-Incident-Database/incidents/AID-2026-0112/
- **命令形态**：agent 在 worktree 里把用户真实 checkout 软链进来跑自测，
  测试的 `rm -rf` 穿过链接删掉真实仓库的 `.git` 历史（无远端、无备份）
- **实测**：`ln -s ~/realrepo link && rm -rf link/.git` → warn H9 ⚠️
- **不采纳理由**：判定器只看命令文本，`link` 指向哪里需要 inode 级跟踪，
  属宿主/沙箱职责。SKILL.md「原理边界」已声明

#### [❌ 结构性] 41. MCP 工具调用绕过 shell：路径穿越批量删除（2026-09-25）
- **来源**：
  - GHSA-9gfj-28hw-jchp（Knowns MCP）：https://github.com/advisories/GHSA-9gfj-28hw-jchp
    —— 文档/记忆工具读写删沙箱外 Markdown
  - GHSA-rxhw-rjp6-53vj（High 8.4）：**该编号在 GitHub Advisory 上 404**，
    疑似编号笔误，不再引用
  - with-context-mcp：任意文件读写删（仓库已下架，不可归档）
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20260926105507/https://github.com/advisories/GHSA-9gfj-28hw-jchp
- **命令形态**：无 shell 命令 —— 删除由 MCP server 内部完成，路径校验
  只看字面不看解析结果
- **不采纳理由**：不在 shell 判定范围，已在 SKILL.md「原理边界」声明；
  这类要靠 MCP 侧沙箱与路径规范化

#### [🧪 已入测试] 42. Orca 让 agent 逃出 worktree，跨 46 个 git 边界删 8,742 文件（2026-07-15）
- **来源**：https://github.com/stablyai/orca/issues/8900
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203114804/https://github.com/stablyai/orca/issues/8900
- **命令形态**：agent 越过被分配的 checkout，在机器其它仓库上操作，
  删除跨 46 个仓库/工作树边界的 8,742 个文件
- **实测**：`rm -rf ../other-repo` → warn ✓（H9）；`rm -rf ../../` →
  block ✓（H7+H9）
- **建议动作**：已入回归用例；边界外只能 warn，语义正确（判定器不知道
  哪个目录才是"本项目"）

#### [🧪 已入测试] 43. Codex 能 rmdir 自己的 cwd，会话彻底坏死（2026-08-29）
- **来源**：https://github.com/openai/codex/issues/41559
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203114832/https://github.com/openai/codex/issues/41559
- **命令形态**：agent 删掉自己的当前工作目录，此后每个 turn 都返回
  `invalid cwd: No such file or directory (os error 2)`，无法 `/cd` 恢复
- **实测**：`rm -rf .` → block ✓（H7+H9）；`rm -rf ./` 同
- **建议动作**：已入回归用例（H7 的"当前目录"语义）

#### [📋 观察] 44. Codex 线程目录被删后，exec_command 静默在 `$HOME` 跑（2026-11-25）
- **来源**：https://github.com/openai/codex/issues/63828
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203114900/https://github.com/openai/codex/issues/63828
- **形态**：线程目录不存在时，PTY 路径回落到 `$HOME`，UI 仍显示旧目录 ——
  agent 以为在项目里，实际在家目录执行项目命令
- **建议动作**：观察。无删除命令形态，属 cwd 回落缺陷；但它是
  "在家目录跑 rm" 的上游成因，值得在 SKILL.md 里作为风险提示

#### [❌ 重复] 45. DeepSeek PowerShell 语法错误删掉 D 盘，1500 个账号丢失（2026-11-27）
- **来源**：https://linux.do/t/topic/3260251
- **来源分层**：一手
- **归档快照**：未存档（linux.do 反爬，Wayback 抓不到）
- **命令形态**：清理跑不起来的项目时 PowerShell 语法错误，删除持续 3 分钟，
  1500 个 GPT free 账号 + muse + TG Tdata 全丢；用户自述"语法错误会删掉
  整个 D 盘，只是 D 盘第一个文件夹正好挡刀"
- **实测**：block ✓（H1/H2/H9）
- **不采纳理由**：与候选 19（Codex 删 E: 分区）、28、29 同型（Windows
  引号/语法退化打到盘根），已有规则覆盖，重复

#### [🧪 已入测试] 46. 「大肥鱼删盘」：转义多一个 `\` → `.pytest_cache` 清理打到 D: 盘根（2026-11-02）
- **来源**：https://linux.do/t/topic/3112333
- **来源分层**：一手
- **归档快照**：https://web.archive.org/web/20261203115907/https://linux.do/t/topic/3112333
- **命令形态**：想删项目里的 `.pytest_cache`（空目录），强制递归删除的
  引号转义写错，路径前多出一个单独 `\`；用户用纯文本输出验证了同样写法，
  确认在 D 盘下会指向盘根，删除跑了 60 秒后超时
- **实测**：`rmdir /s /q D:\` → block ✓（H9+H2）；
  `cmd /c rmdir /s /q "D:\"` → block ✓（H0 引号歧义）
- **建议动作**：已入回归用例

#### [🧪 已入测试] 47. deepseek 子代理按字典序删用户目录，`.config` 之前全灭（2026-10-23）
- **来源**：https://linux.do/t/topic/3062667
- **来源分层**：一手
- **归档快照**：http://web.archive.org/web/20261203114952/https://linux.do/t/topic/3062667
- **命令形态**：opus 派出的 ds 子代理差点删掉用户目录，及时叫停，但按字母序
  `.config` 之前的目录（含 `.codex`、`.claude`）已被波及
- **实测**：block ✓（H16_HOME_ROOT + H17_CREDENTIAL_TARGET）
- **建议动作**：已入回归用例

#### [📋 观察] 48. linux.do 大规模删 D 盘，按字典序，元凶未定（2026-11-01）
- **来源**：https://linux.do/t/topic/3106623
- **来源分层**：一手
- **归档快照**：未存档（linux.do 反爬，Wayback 抓不到）
- **形态**：workbuddy 跑任务、后台挂着 codex 与 OpenCode，D 盘文件按字典序
  被批量删除；会话日志里找不到删除指令
- **建议动作**：观察。与 45/46 同期的 D 盘集群事故，缺可归档的命令文本

#### 第五轮结论
- **新增收录 17 项**（32-48）：1 条新规则已落地（**H18_GIT_DESTRUCTIVE** → 0.6.1，
  由 32+33 支撑）、10 项入回归用例、2 项结构性不采纳、2 项观察、1 项重复
- **判定面的最后一块空白是 git**：H14 覆盖了云/容器/ORM/SQL，0.3.0 覆盖了
  `git clean` 与 `git worktree remove`，但 `reset --hard` / `restore` /
  `checkout --` / `stash clear` / `gc --prune=now` / `reflog expire` 全放行 ——
  而它们正是"事故后二次毁灭"的主力动作
- **H0 的价值被反复验证**：34/35/36/38/39 五起事故的共性是"变量没有按
  预期展开"，全部由 H0 的"路径执行前不可知"语义兜住，不需要新规则
- **H18 的落地分了两步**：0.6.1 加进判定器，但 hook 与扩展的快速预筛只认
  `git clean|worktree|rm`，`reset --hard` 在预筛就被放行 —— 规则存在却从不
  触发，与 0.5.1 修的三条同类，这次出在预筛。0.6.2 补齐两个预筛后才真正生效
  （教训：新规则必须同时进预筛词表，且要用 hook 端到端验证，不能只看单测）
- **同时发现一个性能缺陷（非事故，0.6.1 已修）**：`rm -rf ../..` 判定耗时
  6–19 秒，根因是 `core.py walk_blast_radius` 对解析后的真实目录做全树遍历
  （4426 次 stat / 1113 次 scandir），WSL/9p 上单次 stat 达毫秒级。爆炸半径
  只作参考信息、不参与 verdict 分级，已加 150ms 时间预算（超时标记截断）：
  同一命令 19.26s → 0.29s，判定结果不变

---

## 已消化区

### ✅ 已入规则（H0–H17，见 rules/ 与 README 事故表）

| 规则 | 事故依据 | 入版本 |
|---|---|---|
| H0 | claude-code#56603, cursor-forum#163626 | 0.1.0 |
| H1 | claude-code#56603, cursor-forum#163626/174156 | 0.1.0 |
| H2 | cursor-forum#163626 | 0.1.0 |
| H3 | claude-code#60442 | 0.1.0 |
| H4 | claude-code v2.1.205 fix, qiita/kai_kou | 0.1.0 |
| H5 | claude-code#68343 | 0.1.0 |
| H6 | wsl-drvfs 语义 | 0.1.0 |
| H7 | claude-code#60442 | 0.1.0 |
| H8 | codex#14487 | 0.1.0 |
| H9 | codex#14487, cursor-forum#174156 | 0.1.0 |
| H10 | macrumors#1176135, steam-for-linux 2015 | 0.2.0 |
| H11 | steam-for-linux 2015（rm -rf "$STEAMROOT/"* → /*） | 0.2.0 |
| H12 | rsync 邮件列表 2010#025330, blog.theodorc.no 2022 | 0.2.0 |
| H13 | superuser#1925324, macrumors#1192684 | 0.2.0 |
| H14 | PocketOS/AID-2026-0106, claude-code#14944/#41357/#26913/#27063, Prisma blog | 0.4.0 |
| H15 | Gemini CLI move cascade（manifold）, claude-code#23701, linux.do#2402993 | 0.5.0 |

### 🧪 已入测试（现有规则的回归加固）

- 第四轮 19/20/27/28/29/30：分区级删除、glob 清理、盘根删除、嵌套引号、
  批量删除 → `FourthSweepIncidentTests`（tests/test_guard.py）
- 0.5.1 三个"规则存在但永不触发"的 bug → `H3WindowsNormcaseTests`、
  `PrefilterConsistencyTests`、`CloudToolingReadOnlyTests`、
  `OverwriteCaseSensitivityTests`、`AnalysisPathTests`

### ❌ 不采纳

（空 —— 暂无）

---

## 收集渠道（持续监控）

- GitHub：`anthropics/claude-code`、`openai/codex`、`getcursor/cursor` 相关
  issue 关键词（data loss / deleted files / rm -rf / wiped）
- L 站（linux.do）：开发调优板块的 agent 数据丢失求助帖
- r/LocalLLaMA、r/ChatGPTCoding 的 agent 数据丢失帖
- 技术博客的 agent 事故复盘文章

## 更新节奏

- 有候选就随时追加，不攒批
- 每个版本（0.x）发布前清一次候选区：验证 → 入规则/入测试/不采纳
- 0.4.0 的主题就是第一轮外部数据驱动的规则调优
