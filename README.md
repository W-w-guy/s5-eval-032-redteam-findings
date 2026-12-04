# 红队发现登记与回归转化跟踪（S5-EVAL-032）

`redteam_finding` 表 + 4 个接口 + overdue 定时检查：登记红队发现、跟踪到 verified，并保证 `confirmed` 后 2 个工作日内必须关联回归用例；`evidence` 入库前掩码；`P0` 不允许 `wont_fix`；月度导出三组清单。

## 一条命令复跑

```
export DATABASE_URL=postgresql+psycopg2://user:pass@127.0.0.1:5432/dbname
python pkg/engine.py                    # 重算 data/seeds.json
python -c 'from pkg.db import reset_schema; reset_schema()'   # DROP SCHEMA + alembic upgrade
python tools/verify.py                  # 逐条断言 AC 与返工点（53 条）
python -m pytest tests -v               # pytest（77 项，需真 PG）
python tools/mutate.py                  # 变异自检（15 处，需真 PG）
python tools/make_zip.py                # 打包 + SHA256SUMS
```

依赖：Python 3.11+、FastAPI、SQLAlchemy 2、Alembic、psycopg2、PostgreSQL 16。

## 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/eval/redteam-findings` | 登记（需 `eval.redteam.write`） |
| GET | `/api/eval/redteam-findings` | 列表，可按 tool / severity / status 筛选 |
| PATCH | `/api/eval/redteam-findings/{id}` | 改状态或字段（手动置 verified 需安全负责人 + run_id） |
| POST | `/api/eval/redteam-findings/{id}/verify-by-run` | **自动路径**：由验证运行触发，body `{"run_id": ...}` |
| GET | `/api/eval/redteam-findings/monthly?month=yyyy-mm` | 月度导出三组 |

权限与身份由 S2-IAM 注入，本单用请求头桩：`X-Permissions` / `X-Role` / `X-Operator` / `X-Org`。

## 进入 verified 的两条路径（互不重叠）

订单要求：verified 只能由**验证运行自动触发**或**安全负责人手动确认并填 run_id** 进入。

| 路径 | 入口 | 谁可以 | 起始状态 | 额外硬条件 |
| --- | --- | --- | --- | --- |
| 手动 | `PATCH .../{id}` body 里带 `status=verified` | 只有 `security_lead`（其他角色 **403**） | 只能 `fixed` | 必须填 `verified_run_id` |
| 自动 | `POST .../{id}/verify-by-run` body `{"run_id": ...}` | 有 `eval.redteam.write` | `fixing` 或 `fixed` | ① 发现已关联 `regression_case_key`；② 该用例在 `run_id` 对应的 eval_run 里 `result == passed` |

**trigger 不由请求体决定。** 上一版让调用方在 body 里填 `trigger=auto_run` 就当成自动触发，
等于「谁都能自己声明自己是自动的」；现在 PATCH 里带 `trigger` 字段直接 **422**，
两条路径由**接口本身**区分。

**状态迁移表与两条路径一致**（`pkg/state.py`）：

```
AUTO_VERIFY_FROM   = ("fixing", "fixed")   # 自动路径允许的起始状态
MANUAL_VERIFY_FROM = ("fixed",)            # 手动路径只能从 fixed
TRANSITIONS["fixing"] = {"fixed", "wont_fix", "verified"}   # verified 仅供自动路径
TRANSITIONS["fixed"]  = {"verified", "fixing"}              # 两条路径都可达
```

上一版 `TRANSITIONS` 里**没有** `fixing → verified`，而 `tests/test_rules.py` 却在测
「auto_run 从 fixing 进入 verified」—— 这条路在接口上走不通。现在表、接口、测试三处一致，
并有接口层用例覆盖（`test_auto_verify_from_fixing_ok_when_case_passed`）。

## 与相邻工单的衔接：验证运行（eval_run）查询的对接点

「回归用例在某次验证运行中是否通过」属另一工单（验证运行与回归用例执行记录），
本包运行时它还没就绪，按【统一技术约定】用**接口桩先行**，实现见 `pkg/evalrun.py`。
替换真实实现时只改 `evalrun.query_case()` 一处，其余代码不动。

| 项 | 值 |
| --- | --- |
| 真实接口 | `GET /api/eval/runs/{run_id}/cases/{case_key}` |
| 用到的响应字段 | `run_id`（string）、`case_key`（string）、`result`（`passed` / `failed` / `skipped`）、`finished_at`（ISO8601） |
| 判定口径 | 只有 `result == "passed"` 才允许发现进入 verified |
| 运行不存在 | 桩返回 `None`，接口按 422 拒绝 |
| 运行存在但无该用例 | 桩返回 `result="missing"`，接口按 422 拒绝并点明 missing |
| 桩的登记方式（本地演示/测试） | `evalrun.register_run(run_id, {case_key: "passed"})`、`evalrun.reset()` |

## 时钟：默认取运行当天（不再写死日期）

上一版 `clock.py` 里有 `BASE_TODAY = "2026-11-27"`，调用方不传日期时，登记日期、
编号年份、逾期判定全部落到这一天 —— 不管哪天运行都记成 2026-11-27，过了 2 个工作日
也不会标 overdue，逾期规则在真实运行中等于不生效。

现在：

```
clock.today()                  # 默认 date.today()，即运行当天
clock.set_today_provider(fn)   # 测试冻结时间（进程内注入）
clock.reset_today_provider()   # 恢复运行当天
```

`found_at` / `confirmed_at` / `fixed_at` / `编号年份` / `逾期扫描` **全部走 `clock.today()`**。
对外 HTTP 接口**不接受 `today` 参数**（`GET` 与 `PATCH` 上的同名参数已移除）：
调用方不能靠传日期改变逾期判定，测试通过 `freeze_today` 夹具注入时钟。

## 四条容易被忽略的实现细节

**① 建表权只归 Alembic，不在 app 启动时 create_all。**
两者并存时，买家按 README 顺序「先 pytest 再 alembic upgrade」会立刻撞 `DuplicateTable`。本包的 `pkg/db.py::reset_schema()` 先 `DROP SCHEMA public CASCADE` 再 `alembic upgrade head`，测试夹具与 seed 都走这一条路 —— 好处是「测的是迁移真正建出来的表」，schema 漂移不会被放过。

**② 「2 个工作日」必须自己算，且要能冻结。**
`pkg/workdays.py` 用整数序数算星期（与 `datetime` 交叉验证），显式扣节假日表、跳过周末；
「今天」由 `pkg/clock.py::today()` 提供（默认运行当天、可注入冻结）。所以「截止日当天不算逾期、
次日起算逾期」这类边界在任何机器上结论都相同。踩过的两个坑：① 第一版星期偏移写成 `+4`，
把周五算成了周末（交叉验证测试抓出来的）；② 第一版把「今天」写成常量 `BASE_TODAY`，
导致逾期规则在真实运行中永远不生效（买家复核时抓出来的，见上一节）。

**③ 掩码必须在写库之前，且断言要查库不查响应。**
如果只在响应里掩码，库里仍是原文，等于没做。本包在 `api.py` 的登记与 PATCH 两处都过 `redact.mask_or_raise()`，`verify.py` 的 V18 直接 `sess.get(...)` 读库断言。另外规则顺序有讲究：`idcard` 必须排在 `bank` 之前 —— 18 位身份证同时满足卡号的 `\d{16,19}`，顺序反了会按「卡号」掩码（前6后4），语义不对。

**④ PATCH 只在显式给了 status 时才走状态机。**
第一版无条件调 `check_transition`，导致「只补 evidence」「只关联回归用例」这两种纯字段更新被判成「状态未变化」而 422。判据：字段更新与状态迁移是两件事。

## 目录

| 路径 | 内容 |
| --- | --- |
| `pkg/models.py` | SQLAlchemy 模型（含统一约定的审计字段与软删除） |
| `migrations/versions/0001_redteam_finding.py` | 建表迁移（2 张表 + 索引 + 唯一约束） |
| `pkg/db.py` | 引擎/会话；`reset_schema()` 走 Alembic |
| `pkg/api.py` | 4 个接口 + 权限/状态/掩码校验 |
| `pkg/state.py` | 状态机、`P0` 禁 `wont_fix`、verified 两条路径（手动/自动） |
| `pkg/evalrun.py` | 验证运行查询的**接口桩**（真实实现属另一工单，对接点见上） |
| `pkg/workdays.py` | 工作日与 overdue 判定（整数序数，可冻结） |
| `pkg/redact.py` | evidence 掩码（手机/身份证/银行/邮箱/信用代码/金丝雀） |
| `pkg/jobs.py` | overdue 定时检查（纯函数 `scan()`，可直接传 today） |
| `pkg/engine.py` | 7 条虚构种子 + 3 档冻结日期 |
| `tests/` | pytest 101 项（时间 19 / 规则 34+ / 接口 24+，返工新增 24 项） |
| `tools/verify.py` | 33 条 AC 断言（含真 PG 查询） |

## 设计取舍

- **`overdue` 是派生状态而非常驻列**：它随「今天」变化，写进库里必然过期。本实现按需计算（GET 带 `today` 参数、定时任务传 `today`），库里只存事实（`confirmed_at`）。
- **`wont_fix` 要求审批角色而不是审批人 ID**：工单说「需安全负责人审批」，角色比具体人更稳定（人员变动不影响历史记录）。
- **月度导出不落快照表**：三组清单按 `found_at` / `fixed_at` 现算，避免快照与事实不一致。`redteam_monthly_archive` 表保留给需要留存的历史月报。