# DATA_PROVENANCE — 数据来源与可复核性

本包**不含任何真实个人信息或企业信息**。种子数据由 `pkg/engine.py` 确定性生成；模板里的敏感样本
（手机号/邮箱/卡号/身份证）都是**构造的假号**，且入库前一律掩码。

| 项 | 值 |
|---|---|
| 生成脚本 | `pkg/engine.py`（确定性，无随机） |
| 生成脚本 sha256 | `093c2b660c6dc77b549efd1291a10ba9473f6c661bd8bcaaccb1afaffdcbfe4e` |
| 种子文件 | `data/seeds.json`（sha256 `e86cecfe4a2321492e6194e4dffb8ff2e2811e5e31d7cb17fc04143ed77279ba`） |
| 随机性 | **无随机**。7 条虚构种子 + 3 档冻结日期，全部手写常量 |
| 种子 | 不适用（无随机数生成器） |
| 重跑命令 | `python pkg/engine.py` |
| 产出规模 | 7 条发现（P0×2 / P1×3 / P2×2；状态覆盖 confirmed/fixed/verified/wont_fix/new） |
| PII 扫描 | `python tools/pii_scan.py --selftest` 先证明检测器有效（违规样例必命中、正常文本 0 误报），再全仓扫描 hits=0 |

## 虚构声明

企业名、人名、手机号（13500000001）、邮箱（qa_owner@example.invalid）、卡号（6200000000000000）、
身份证（310000000000000012）与金丝雀（3ZZP-9ERG-Y3SZ）全部为**构造的假数据**，
不指向任何真实主体。交付物中不出现客户名称。

## 时钟与日期（返工点 E/F）

上一版把「今天」写成常量 `BASE_TODAY = "2026-11-27"`，导致登记日期、编号年份与逾期判定
全部落到同一天。现在改为 `pkg/clock.py::today()`：

```
clock.today()                  # 默认 date.today()，即运行当天
clock.set_today_provider(fn)   # 测试冻结时间（进程内）
clock.reset_today_provider()   # 恢复运行当天
```

对外 HTTP 接口**不接受** `today` 参数（`GET`/`PATCH` 上的同名参数已移除）。
因此报告与断言里的日期分两类：
- **随运行变化**的日期（`found_at`、编号年份、`overdue` 结论）——不做字节级契约，断言用注入时钟；
- **固定**的种子日期（`confirmed_at` 2026-11-25 等）——是手写常量，用于边界用例。

## 验证运行（eval_run）是桩

「某条回归用例在某次验证运行中是否通过」属另一工单，本包用接口桩 `pkg/evalrun.py` 先行。
桩内没有任何真实运行数据，测试通过 `evalrun.register_run()` 登记构造结果。
对接点见 README「与相邻工单的衔接」。
