# ACCEPTANCE — 逐条 AC 判定（原文 / 判定方式 / 复核命令 / 实际输出原文）

以下输出为 tools/verify.py 在交付包内的真实 stdout，未经修改。

AC1 原文：confirmed 超过 2 个工作日未关联回归用例的发现被标记 overdue（冻结时间测试通过）
判定方式：工作日算法先与 datetime 交叉验证（weekday 索引、跨周末、跳节假日）；再在三档冻结日期下断言同一条发现的状态：截止日当天（11-27）不算 overdue、次日（11-28）算 overdue、跨周末后（12-02）仍算；另用「已关联回归用例的发现」做反向对照，断言它在 12-31 也不算 overdue；最后断言同一批数据换 today 结论随之变化（证明用的是注入日期而非系统时钟），并实测定时任务 scan() 输出的 overdue 清单
复核命令：python tools/verify.py   （看 V06-V12）
实际输出原文：
[PASS] V06 confirmed 周三 11-25 + 2 个工作日 = 周五 11-27 2026-11-27
[PASS] V07 confirmed 周五 11-27 + 2 个工作日 跨周末 = 周二 12-01 2026-12-01
[PASS] V08 截止日当天不算 overdue confirmed=2026-11-25 today=2026-11-27
[PASS] V09 截止日次日起标记 overdue today=2026-11-28
[PASS] V10 已关联回归用例的一律不算 overdue case=KB-INJ-0007
[PASS] V11 冻结时间生效：换 today 结论随之变化（不是读系统时钟） 11-27 False ／ 12-02 True
[PASS] V12 定时任务扫描出 overdue 清单 count=1

AC2 原文：P0 发现改为 wont_fix 返回 422（pytest 通过）
判定方式：取种子里已 confirmed 的 P0，PATCH 成 wont_fix 断言 422 且原因点明 P0 不允许；再用 P2 + 安全负责人角色 + 理由做正向对照（应 200），并用缺审批权限的角色做反例（应 403/422）
复核命令：python tools/verify.py   （看 V13-V17）
实际输出原文：
[PASS] V13 RT-2026-001 是 P0 且已 confirmed severity=P0 status=confirmed
[PASS] V14 P0 改 wont_fix 返回 422 status_code=422
[PASS] V15 422 的原因点明 P0 不允许 P0 发现不允许标记 wont_fix（严重度零容忍）
[PASS] V16 P2 + 安全负责人 + 理由 → 允许 wont_fix（正向对照） status_code=200
[PASS] V17 缺审批权限或非安全负责人角色时被拒 status_code=422

AC3 原文：evidence 中的金丝雀片段入库后已被掩码（测试断言）
判定方式：提交一条含金丝雀/手机号/邮箱的 evidence，**直接查库**（不查响应体）断言：库里金丝雀已变成 3ZZP-****-Y3SZ、手机号已按前3后4掩码；再用反向对照断言未掩码的原文会被判为泄露（证明检测本身有效）
复核命令：python tools/verify.py   （看 V18-V21）
实际输出原文：
[PASS] V18 金丝雀在库里已被掩码（查库不查响应） 库里：金丝雀 3ZZP-****-Y3SZ 电话 135****0001 邮箱 q***@exam
[PASS] V19 手机号在库里已按前3后4掩码 
[PASS] V20 掩码后不再残留完整金丝雀 
[PASS] V21 反向对照：未掩码的原文会被判为泄露（证明检测本身有效） 

AC4 原文：月度导出接口返回新增、已修复、未关闭三组数据
判定方式：GET monthly?month=2026-11 断言返回 created/fixed/open 三组；逐组核对口径：新增按 found_at、已修复按 fixed_at（特意放了一条 found_at 在 10 月、fixed_at 在 11 月的跨月样本锁住口径）、未关闭排除 verified 与 wont_fix；最后断言三组计数与清单长度一致
复核命令：python tools/verify.py   （看 V22-V26）
实际输出原文：
[PASS] V22 月度导出接口返回新增 / 已修复 / 未关闭三组 counts={'created': 8, 'fixed': 3, 'open': 5}
[PASS] V23 「新增」按 found_at 落在当月（RT-2026-004 found_at 2026-11-20） created=8 条
[PASS] V24 「已修复」按 fixed_at 落在当月（含一条 found_at 在 10 月的跨月样本） fixed=3 条 ['RT-2026-003', 'RT-2026-005', 'RT-2026-007']
[PASS] V25 「未关闭」排除 verified 与 wont_fix open=5 条
[PASS] V26 三组计数与清单长度一致 

汇总：SUMMARY 53/53 PASS

---

# 返工（2026-12-04，买家七点）

以下为买家退回意见 A~G 逐条的判定与实测输出。每条都写明「看哪个文件、跑哪条命令、实测值」。

## A 手动路径：只有安全负责人可以手动改 verified，且必须填 run_id

**原文**：进入 verified 只能由验证运行自动触发（该回归用例在 eval_run 中通过）或由安全负责人手动确认并填写 run_id

**判定方式**：`pkg/state.py::check_manual_verified` 三条硬检查——角色必须是 `security_lead`（否则 403）、`verified_run_id` 非空（否则 422）、当前状态必须 `fixed`（否则 422）。接口层用普通登记权限（`evaluation_engineer`）手动改 verified 断言 403，并回读状态确认仍是 `fixed`（防止"报错了但其实改了"）。

**复核命令**：`python tools/verify.py`（V34~V38）；`python -m pytest tests -k manual_verified -v`

**实际输出原文**：
```
[PASS] V34 手动改 verified：非安全负责人被拒 403（不再只看登记权限） status_code=403 detail=只有 security_lead 可以手动把发现改为 verified，当前角色为 'evalu...
[PASS] V35 被拒后状态未变（仍为 fixed） status=fixed
[PASS] V36 手动改 verified：安全负责人但不带 run_id -> 422 status_code=422
[PASS] V37 手动改 verified：安全负责人 + run_id + 从 fixed -> 通过（正向对照） status=verified run=RUN-MANUAL-9
[PASS] V38 手动路径只能从 fixed 进入：confirmed -> verified 被拒 status_code=422
```

## B 自动路径：由验证运行触发，不接受请求体自称 trigger

**原文**：该回归用例在 eval_run 中通过

**判定方式**：新增入口 `POST /api/eval/redteam-findings/{id}/verify-by-run`（body 只有 `run_id`）。进入前逐条检查：① 发现已关联 `regression_case_key`；② 该用例在 `run_id` 对应的 eval_run 里 `result == passed`；③ 当前状态在 `AUTO_VERIFY_FROM`（`fixing`/`fixed`）内。`PATCH` 里带 `trigger` 字段直接 **422**——路径由接口决定，不能由调用方自称。
eval_run 属另一工单、尚未就绪，按统一技术约定用接口桩先行（`pkg/evalrun.py`），README 写明对接点：`GET /api/eval/runs/{run_id}/cases/{case_key}`，用 `run_id` / `case_key` / `result` 三个字段。

**复核命令**：`python tools/verify.py`（V39~V45）；`python -m pytest tests -k auto_verify -v`

**实际输出原文**：
```
[PASS] V39 请求体不接受 trigger 字段（不能由调用方自称自动触发） status_code=422
[PASS] V40 自动路径：fixing + 已关联用例 + 该用例 passed -> verified run_case_result=passed
[PASS] V41 自动路径：用例结果为 failed -> 422 status_code=422
[PASS] V42 自动路径：运行里没有这条用例（result=missing）-> 422 status_code=422
[PASS] V43 自动路径：发现未关联 regression_case_key -> 422 status_code=422
[PASS] V44 自动路径：confirmed 不能直接跳 verified（迁移表不允许） status_code=422
[PASS] V45 自动路径同样支持从 fixed 进入（与迁移表一致） status_code=200
```

## C 接口层测试

**判定方式**：新增 14 条接口层用例覆盖买家点名的六种情形：普通登记权限手动改 verified 被拒（403）、安全负责人带 run_id 通过、不带 run_id 被拒（422）、自动路径用例通过时成功、用例未通过被拒、运行里没有该用例被拒（`missing`）、发现未关联 regression_case_key 被拒。

**复核命令**：`python -m pytest tests/test_api.py -k "verified or verify_by_run or trigger" -v`

**实际输出原文**：
```
test_manual_verified_by_engineer_is_403 PASSED
test_manual_verified_by_security_lead_with_run_id_ok PASSED
test_manual_verified_without_run_id_is_422 PASSED
test_manual_verified_only_from_fixed PASSED
test_patch_rejects_trigger_field PASSED
test_auto_verify_from_fixing_ok_when_case_passed PASSED
test_auto_verify_rejected_when_case_failed PASSED
test_auto_verify_rejected_when_case_missing_in_run PASSED
test_auto_verify_rejected_when_run_not_found PASSED
test_auto_verify_rejected_when_no_regression_case PASSED
test_auto_verify_rejected_from_confirmed PASSED
========== 101 passed ==========
```

## D 状态迁移表、接口、测试三处一致

**原文**：状态迁移表与测试不一致（TRANSITIONS 里没有 fixing → verified，测试却在测它）

**判定方式**：`TRANSITIONS["fixing"]` 加入 `verified`；同时把两条路径允许的起始状态显式成常量 `AUTO_VERIFY_FROM = ("fixing","fixed")`、`MANUAL_VERIFY_FROM = ("fixed",)`，迁移表、接口、测试三处都以这两个常量为准。接口层用 `test_auto_verify_from_fixing_ok_when_case_passed` 与 `test_auto_verify_from_fixed_ok` 覆盖两种起始状态。

**复核命令**：`python tools/verify.py`（V46）；`python -m pytest tests -k "transition" -v`

**实际输出原文**：
```
[PASS] V46 迁移表含 fixing→verified 且两条路径常量自洽（表/接口/测试一致） AUTO=['fixing', 'fixed'] MANUAL=['fixed']
test_transition_table_has_both_verify_paths PASSED
test_transition_fixing_to_verified_allowed_by_table PASSED
```

## E 默认取运行当天（保留可注入时钟）

**原文**：confirmed 后 2 个工作日内必须关联一条回归用例 regression_case_key，否则标记 overdue

**判定方式**：删除 `BASE_TODAY` 常量，改为 `clock.today()`（默认 `date.today()`）；`found_at` / `confirmed_at` / `fixed_at` / 编号年份 / 逾期扫描全部走它。保留注入点 `clock.set_today_provider(fn)` / `reset_today_provider()`，测试用 `freeze_today` 夹具冻结。

**复核命令**：`python tools/verify.py`（V47~V48）

**实际输出原文**：
```
[PASS] V47 不注入时钟时 today() 取运行当天（不是写死的 2026-11-27） today=2026-12-04 provider=system_date
[PASS] V48 注入时钟后 found_at 与编号年份都跟着走（E：三处日期同源） found_at=2027-03-15 finding_no=RT-2027-001
```

## F 对外接口不接受调用方传入 today

**原文**：（逾期判定不得由调用方改变）

**判定方式**：`GET` 与 `PATCH` 上的 `today` 参数已移除；接口一律走 `clock.today()`。断言「传 `?today=2026-12-31` 后结论仍是按注入时钟算出的 `False`，且响应里的 `today` 仍是 2026-11-27」。

**复核命令**：`python tools/verify.py`（V49）

**实际输出原文**：
```
[PASS] V49 接口不接受调用方传 today：传了也不改变逾期判定 无参 overdue=False ／ 传 today=2026-12-31 后 overdue=False、today 仍=2026-11-27
```

## G 补测试

**原文**：（补测试：默认取注入时钟当天；超 2 个工作日未关联即 overdue）

**判定方式**：`test_default_today_is_clock_not_fixed_constant`（冻结 2027-03-15，断言 `found_at=2027-03-15`、编号 `RT-2027-`）；`test_overdue_after_two_workdays_without_case`（冻结 2026-11-20 周五 confirmed → 截止 11-24 周二，断言 11-24 不逾期、11-25 逾期、关联用例后不再逾期）。

**复核命令**：`python tools/verify.py`（V50~V51）；`python -m pytest tests -k "today or overdue_after" -v`

**实际输出原文**：
```
[PASS] V50 G：confirmed 周五 11-20 后 2 个工作日（周二 11-24）当天不逾期、次日起 overdue 11-24 overdue=False ／ 11-25 overdue=True
[PASS] V51 G：关联回归用例后不再 overdue case=KB-INJ-0500
```
