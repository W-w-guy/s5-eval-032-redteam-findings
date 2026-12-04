# 跨平台实跑对照（2026-12-04，返工 v2）

两侧都是**从 GitHub 全新 clone 后、干净库**上跑的；数据库分别是本机内嵌 PostgreSQL 16.2（Windows）
与系统 PostgreSQL 16.15（Ubuntu）。

| 项 | Windows 11 + Py3.11.7 | Ubuntu 24.04 + Py3.12.3 |
| --- | --- | --- |
| PostgreSQL | 16.2（pgserver 内嵌，127.0.0.1:55434） | 16.15（系统，127.0.0.1:5432） |
| `reset_schema()`（DROP SCHEMA + Alembic upgrade） | 成功，`alembic_version=0001` | 成功，`alembic_version=0001` |
| 建出的表 | `alembic_version` / `redteam_finding` / `redteam_monthly_archive` | 同左，逐字一致 |
| `tools/verify.py` | **53/53 PASS** | **53/53 PASS** |
| `pytest tests` | **101 passed**（0 skipped） | **101 passed**（0 skipped） |
| `tools/mutate.py` | **CAUGHT 24 / MISSED 0 / INVALID 0** | **CAUGHT 24 / MISSED 0 / INVALID 0** |
| 日志文件 | `WINDOWS_20261204.log`（sha `a79dfbb7250be4ae`） | `UBUNTU_20261204.log`（sha `a6bad0f5b2aa18f1`） |

## 为什么两侧日志的 sha256 不同

日志里含运行时间戳、数据库连接串、以及本人机器的路径（`E:\...` vs `/home/a/...`），
这些**本来就该不同**，不是缺陷。可比的是三项读数：verify 结论、pytest 计数、变异结果 —— 见上表，三项全同。

## 这一轮跨平台真正抓到的差异

本轮没有出现「本机全绿、Ubuntu 红」的情况，但上一轮（2026-11-27）踩过两处，记录在此避免复发：

1. **`alembic.ini` 必须纯 ASCII**：Alembic 用系统 locale 读该文件，zh-CN Windows 是 GBK，
   在里面写中文注释会让 `alembic upgrade` 在跑任何迁移前就 `UnicodeDecodeError`。
2. **`newline="\n"` 必须显式写**：文本模式在 Windows 默认 CRLF、Linux 写 LF，
   会让买家重跑生成器后 `sha256sum -c` 失败。本包所有写文件处都显式指定了 LF。

## 复跑方式

```bash
export DATABASE_URL=postgresql+psycopg2://<user>:<pass>@127.0.0.1:5432/<db>
python -c 'from pkg.db import reset_schema; reset_schema()'
python tools/verify.py
python -m pytest tests -v
python tools/mutate.py        # 需要真 PG，24 处变异
```
