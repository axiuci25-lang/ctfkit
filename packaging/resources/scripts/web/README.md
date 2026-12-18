# 注入脚本库（SQL + 其他 10 类）

36 个脚本 + 一个浏览器界面的注入工具包。**只用 Python 标准库**，不装 requests、不装任何东西，拷走就能跑。

- 图形界面：双击 `启动 GUI.bat`，浏览器打开 `http://127.0.0.1:7717`
- 命令行：`python 02_union\union_extract.py --url "http://目标/?id=1" --what data`
- 练手：`python lab\vuln_lab.py --port 8899`，然后打 `http://127.0.0.1:8899/vuln/get?id=1`（数字型 3 列）

---

## 一、先搞清楚自己在哪一步

打一个注入点，永远是这六步，卡住了就看自己停在第几步：

| 步骤 | 要回答的问题 | 用哪个脚本 |
|---|---|---|
| 1 判类型 | 报错里写着什么库？有没有报错？ | `01_probe\param_scan.py` |
| 2 找注入点 | 是 URL 参数、请求头，还是 JSON 字段？ | `01_probe\header_scan.py`、`08_transport\json_probe.py` |
| 3 定列数 | 几列？ | `02_union\orderby_probe.py` |
| 4 找回显 | 第几列的内容会出现在页面上？ | `02_union\union_probe.py` |
| 5 换判据 | 不回显→报错；不报错→布尔；页面不动→时间 | `03_error` / `04_bool` / `05_time` |
| 6 取数据 | 库名表名字段名和值 | `07_dump\schema_dump.py`、`data_export.py` |

**最省力的一条路**：如果只是想拿 flag，直接 `11_ctf\flag_hunt.py`，它把 3~6 步串成一条流水线跑完。

---

## 二、目录和每个脚本干什么

### 01_probe —— 先确认这里真的能注入

| 脚本 | 干什么 |
|---|---|
| `param_scan.py` | 对每个参数塞 7 种闭合符 + 2 组真假条件，按报错/长度波动/状态码/真假差异打分排序。**这是每次打点的第一个命令。** |
| `header_scan.py` | 同一个思路，但探 `X-Forwarded-For`、`Referer`、`User-Agent`、`Cookie` 这些没人当参数看的地方 |
| `waf_fingerprint.py` | 12 家 WAF 的响应特征（Cloudflare / ModSecurity / 阿里云盾 / 长亭雷池 / 安全狗 / F5 / Imperva …），再发 5 条明显攻击看谁拦。**被拦了先跑这个，别瞎变形** |

### 02_union —— 有回显就走这条

| 脚本 | 干什么 |
|---|---|
| `orderby_probe.py` | `ORDER BY` 二分，找第一个报错的序号，减一就是列数。数字型记得 `--quote ""` |
| `union_probe.py` | 塞 `'m1','m2','m3'` 逐列找哪列会回显；`--union-scan` 连列数一起试 |
| `union_extract.py` | 已经把列数和回显列定下来之后，直接取 version / 库名 / 用户 / 表 / 字段 / 任意子查询 |

### 03_error —— 不回显但报错里有值

| 脚本 | 干什么 |
|---|---|
| `err_payload.py` | 五个候选报错函数（extractvalue / updatexml / exp / mssql convert / pg cast）一次全试，看哪个真能吐出值 |
| `err_extract.py` | 用能吐值那个函数分段取长内容。extractvalue 一次只能吐约 32 字符，所以默认 `--slice 30` 往后拼 |

### 04_bool —— 页面只有「对/错」两种

| 脚本 | 干什么 |
|---|---|
| `bool_compare.py` | 六组真假条件对照（数字、字符串、LIKE、比较、NULL、括号），找出这站最稳的那一组判据 |
| `bool_engine.py` | 拿着判据逐字符二分。用 `substr(x,i,1) > 'm'` 字符串比较而不是 `ascii()`，因为前者各库都认 |

### 05_time —— 页面完全一模一样

| 脚本 | 干什么 |
|---|---|
| `time_calibrate.py` | 先量基线抖动，再验证 `sleep` 到底有没有生效，最后给出建议阈值。**不校准直接上时间盲注就是玄学** |
| `time_engine.py` | 同布尔引擎，判据换成「这次是不是明显慢」。阈值按基线 + sleep 秒数的一半自动算 |

### 06_bypass —— 确认是 WAF 之后才用

| 脚本 | 干什么 |
|---|---|
| `keyword_mutate.py` | 一张等价写法表：大小写交替、`/**/` 插空、`/*!50000UNION*/`、`&&`、`MID`、`ORD`、`<=>` … |
| `encode_layers.py` | 九种外壳：原文、URL、双重 URL、全大写 %XX、HTML 实体、Unicode、`0x` hex、隔字注释。`--test` 会逐个真发一遍 |
| `space_comment.py` | 空格被拦时，八种替代写法（`/**/`、`%09`、`%0a`、`+` …）+ 括号包裹 |

### 07_dump —— 把数据搬出来

| 脚本 | 干什么 |
|---|---|
| `schema_dump.py` | 三方言（MySQL / SQLite / PG）自动出库、表、字段 |
| `data_export.py` | `group_concat` 拼一整行出来，可写 CSV。注意 MySQL 默认只吐 1024 字节，得多分段 |
| `hash_hint.py` | 14 种散列指纹（MD5 / NTLM / SHA 系 / bcrypt / MySQL `*40hex` / phpass / argon2 …），认出来再决定怎么爆 |

### 08_transport —— 手工发包

| 脚本 | 干什么 |
|---|---|
| `req_send.py` | 带自定义头、Cookie、POST body、代理的通用发包器，输出状态/长度/耗时/正文 |
| `raw_replay.py` | **把 Burp 里整段请求粘进来**，自动拿它当基线，再逐个位置换注入串做差分 |
| `json_probe.py` | 接口收 JSON 时，按点路径（`user.name`）替换字段值试六种注入串 |

### 09_nosqli —— 换成 MongoDB 之类

`nosql_probe.py`：`$ne` / `$gt` / `$regex` / `$exists` / `$in` / `$where` 六个操作符，三态判定（接口不支持 / 报错回显 / 响应变了）。

### 10_defense —— 反过来看

| 脚本 | 干什么 |
|---|---|
| `code_audit.py` | 扫 .py/.php/.js/.java/.go 里的拼接 SQL 写法，给 文件:行号 + 正确写法 |
| `log_detect.py` | 从访问日志里按 12 条特征挑可疑请求，按 IP 聚合（IP 末位打码） |
| `payload_lint.py` | 检查自己的 payload 哪里有毛病，并输出六种编码版本 |

### 11_ctf —— 限时赛

| 脚本 | 干什么 |
|---|---|
| `flag_hunt.py` | 一条流水线：定列数 → 找回显 → 列表 → 找 flag 列 → 取 → 正则抓 flag |
| `blind_speed.py` | 量延迟抖动，算线性/二分/位运算/字典四种策略的预计耗时，告诉你还来不来得及 |

### 12_report —— 交作业

`report_html.py` 把几个 `--json` 输出合成一份单文件 HTML 报告；`cheatsheet.html` 是速查卡，浏览器直接打开、可直接打印。

---

## 三、约定

1. **每个脚本都有 `--url`**，且必填。
2. **每个脚本都有 `--json`**，输出机器可读结果，方便接着往下传。
3. **退出码**：0 正常、1 没成功（脚本自己会说下一步该跑什么）。
4. 公共函数在根目录 `sqli_common.py`：发包、解析 Burp 原文、识别库、payload 表、编码、画表、存 JSON。写法：

```python
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
```

5. 输出里的颜色只在终端生效，重定向到文件时自动去掉，不会污染 JSON。

---

## 四、本地靶场

```bash
python lab/vuln_lab.py --port 8899
```

五个靶位，分别对应五种情况：

| 地址 | 情况 |
|---|---|
| `/vuln/get?id=1` | 数字型，3 列，有回显 → 练 union |
| `/vuln/err?id=1` | 只回报错，值藏在报错里 → 练报错注入 |
| `/vuln/bool?id=1` | 只回 OK / FAIL → 练布尔盲注 |
| `/vuln/time?id=1` | 页面永远一样，真会延迟 → 练时间盲注 |
| `POST /vuln/post` `/vuln/json` `/vuln/nosql` | 练 POST / JSON / NoSQL |

GUI 左下角有「启动本地靶场」按钮，不用开第二个终端。

---

## 五、容易被卡住的几件事

- **数字型参数要在闭合引号里选「空」**，不然多一个 `'` 直接语法错。
- **`ORDER BY` 报错不等于有注入**，也可能只是超范围。看报错文本是不是数据库抛的。
- **`extractvalue` 一次只吐 32 字符左右**，长内容必须分段拼，别以为取到一半就断了。
- **`group_concat` 默认上限 1024 字节**（`group_concat_max_len`），大表要分段。
- **时间盲注不校准就是玄学**：先跑 `time_calibrate.py`，抖动大于 sleep 的一半就别用这条路。
- **被 403/406 拦住先跑 `waf_fingerprint.py`**。分不清是 WAF 拦还是后端拦，后面所有变形都是浪费。
- **`--probe` 式的多行输出不代表命中**，看脚本自己给的判定结论。

---

## 六、环境

- Python 3.8+（只用标准库）
- Node.js 14+（只有 GUI 需要，用来起本地服务，不装任何 npm 包）
- Windows / macOS / Linux 都行；GUI 里子进程输出按 GBK / UTF-8 自动解码

## 七、界面

左边是分类树（可搜工具名），右边是选中脚本的表单：填参数 → 运行 → 输出直接显示在下面；`命令行等价` 那一条会实时跟着变，可以复制到终端里照跑。三张卡片写清楚「什么时候用 / 需要准备什么 / 会得到什么」。左下角能一键起停本地靶场。


---

## 十二、其他注入类（v3 新增）

不是只有 SQL 注入。下面 7 个脚本都是**只填一个 URL 就能跑**，其余参数全部有默认值。

| 目录 | 脚本 | 一句话 | 判据 |
|---|---|---|---|
| `13_xss` | `xss_scan.py` | 参数值是否原样回到页面 | 原样回显=确认，被转义=疑似 |
| `14_cmd` | `cmd_inject.py` | 命令执行（回显标记 + 延时双手法） | `echo W7XK` 回显 / 慢 5 秒 |
| `15_file` | `traversal_scan.py` | 任意文件读取 | 读到 passwd/win.ini；base64=疑似 |
| `16_ssrf` | `ssrf_scan.py` | 服务器替你发请求 | 云元数据 ami-id / 内网面板 / redis 版本 |
| `17_ssti` | `ssti_scan.py` | 服务端模板执行 | `{{7*7}}` 页面出现 49 |
| `18_xxe` | `xxe_scan.py` | XML 外部实体读文件 | 文件内容回显；base64=疑似 |
| `19_hdr` | `hdr_inject.py` | CRLF 响应头 / LDAP / XPath 三合一 | 响应头多出标记；LDAP/XPath 报错泄漏 |
| `20_scan` | `auto_scan.py` | **一键体检**：一个 URL 全类跑一遍 | 汇总表 + 命中清单 |

用法（一个参数，没有别的）：

```bash
python 20_scan\auto_scan.py --url "http://127.0.0.1:8899/vuln/get?id=1"
python 13_xss\xss_scan.py   --url "http://lab/search?q=hi"
```

可选项（都能不填）：`--param` 指定参数名、`--timeout`、`--cookie`、`--proxy`，各脚本另有 `--technique` / `--os` / `--target` / `--kind` 这类下拉开关。

---

## 十三、参数都变成了「选择」而不是「写代码」

以前要背 SQL、背 payload，现在一律给默认值或下拉：

| 脚本 | 以前要写 | 现在 |
|---|---|---|
| `03_error\err_extract.py` | `--sql "(SELECT version())"` | `--what version`（下拉：版本/库名/用户/表/字段/flag） |
| `05_time\time_engine.py` | 同上 | `--what version` |
| `02_union\union_extract.py` | `--cols 3` 必填 | 默认 3 |
| `02_union\union_probe.py` | 必须给 `--cols` 或 `--union-scan` | 不给就自动从 1 列试到 20 列 |
| `07_dump\data_export.py` | `--table` + `--columns` 必填 | 默认 `users`；`--columns` 不填自动摸字段清单 |
| `06_bypass\encode_layers.py` | `--payload` 必填 | 默认 `1' OR '1'='1` |
| `10_defense\payload_lint.py` | `--payload` 必填 | 默认一个常见串 |

图形界面里只有「目标 URL」一个必填框，其余全部收进 **高级选项（不填也行，全都有默认值）** 折叠区。

---

## 十四、靶场现在有 13 个靶位

```bash
python lab\vuln_lab.py --port 8899
```

| 靶位 | 类型 |
|---|---|
| `/vuln/get?id=1` | 联合查询（3 列，支持 ORDER BY 定列、UNION 回显） |
| `/vuln/err?id=1` | 报错注入（extractvalue / updatexml） |
| `/vuln/bool?id=1` | 布尔盲注（只回 OK / FAIL） |
| `/vuln/time?id=1` | 时间盲注（条件真才睡；可跑 length/substr 真实条件） |
| `/vuln/post` | 表单 POST 注入 |
| `/vuln/json` | JSON 体注入 |
| `/vuln/nosql?user=` | NoSQL `$ne` 绕过 |
| `/vuln/xss?q=` | 反射型 XSS |
| `/vuln/cmd?host=` | 命令注入（echo / 延时） |
| `/vuln/path?file=` | 路径穿越 + php://filter |
| `/vuln/ssrf?url=` | SSRF（云元数据 / 内网面板 / redis） |
| `/vuln/ssti?name=` | 模板注入（6 种外壳都算 49） |
| `/vuln/crlf?next=` | CRLF 响应头注入 |
| `POST /vuln/xxe` | XXE 读文件 |


---

## 十五、三个「能选就别写」的入口（v3.1）

| 想要什么 | 在界面里怎么做 | 对应参数 |
|---|---|---|
| 指定**注入参数名** | 表单第二格「注入参数名」直接输，留空就取 URL 里第一个参数 | `--param` |
| 换**报错函数** | 「报错函数（下拉选）」点开选 updatexml / extractvalue / exp / floor / convert / cast | `--func` |
| 换**闭合引号 / 注释符** | 两个下拉，箭头直接可见（不再藏进折叠区） | `--quote` / `--comment` |

`err_extract.py` 的 `--func` 默认 `auto`：四个函数依次试，谁先吐值就用谁，不用你先跑一遍 `err_payload.py` 才知道该用哪个。

### 速查卡从「死文档」变成脚本

原来 `12_report/cheatsheet.html` 是一份写死的页面，改不了。现在是：

```bash
python 12_report/cheatsheet_gen.py                       # 生成 cheatsheet.html
python 12_report/cheatsheet_gen.py --dbms mysql --what sql --out mysql.html
python 12_report/cheatsheet_gen.py --what time --open     # 生成后直接打开
```

数据源在 `sqli_common.py` 的 `PAYLOADS`，脚本负责拼成可搜索、可一键复制的深色卡片；
命令行参数全是下拉可选项（库类型 / 用途 / 输出文件）。旧文件保留为 `cheatsheet.legacy.html`。

## 十六、界面上所有参数都是"能选就选"

不是只有报错函数一项——整套 37 个脚本的参数全过了一遍，凡是"取值范围有限"的一律做成下拉，凡是"开/关"的一律做成勾选框，没有一个参数需要你背名字再手打。

**规则**

| 参数性质 | 界面形态 | 例子 |
|---|---|---|
| 取值固定几种 | 下拉（带箭头） | 闭合引号 `'` / `"` / 空；注释 `-- -` / `#` / `--+` / `/**/` / 不加；列数 1~10；报错函数；`--what` 取什么 |
| 开 / 关 | 勾选框 | `--len-only`、`--wrapper`、`--follow`、`--all-params`、`--open` |
| 是数字 | 数字框（带上下箭头） | 超时、`--slice`、`--sleep`、`--max`、`--repeat` |
| 常见值 + 可能想自己填 | 下拉最后一项是「**自定义…**」 | 表名、扩展名、要读的系统文件、请求方法 |
| 自由文本 | 输入框 / 多行框 | URL、参数名、payload、请求头（多行＝多个 `--header`） |

**几处容易踩的语义，界面上已经写清楚了**

- 「注入参数名」＝ URL 里那个参数（`?id=1` 就填 `id`）；留空自动取第一个。
- 「结果存成 JSON」：注入类脚本里是**文件路径**（存结果），JSON 接口测试里那个 `--json` 是**请求体字符串**——两者不是一回事，界面里分成了两个不同的格子。
- `req_send` 的请求方法可以选「自动」，有 body 就 POST、没有就 GET。
- `report_html` 的「目标地址」只是写在报告抬头给人看的，不影响发包。
- 数字型注入：闭合引号选「空（数字型）」，脚本会给 `--quote ""`（这一项以前会被前端吞掉，已修）。

**高级选项折叠区**：只放长文本（Cookie、代理、自定义请求头、超时）。下拉和勾选框一律留在主表单里，不用展开就能看见。

---

## 十七、属性测试与不变量（2026-12-16）

```bash
python tests/test_properties.py      # 14 条属性/行为测试，只用标准库；约 2,900 组随机样本 + 固定边界
```

> 2026-12-16 追加（QA F15 / T20）：新增行为测试 `test_short_lived_connection_behavior` —— 真起 `lab/vuln_lab.py`，用 HTTP/1.1 `keep-alive` 发请求，断言响应头 `Connection: close` 且同一连接再发第二个请求不会再得到响应（RST/EOF）。原先只有源码字符串断言。

在真实靶场 `http://154.201.65.47:33623` 上实打后修了一批 SQLite / UNION 路径的坑，**每个 bug 都对应一条可执行不变量**；证明、反例与优化清单见 `docs/不变量与属性测试.md`。要点：

- `sqli_common`：`guess_dbms` 认得 PDO-SQLite 的 `no such table/column/function`、`SELECTs to the left and right of UNION...`（以前误判成 db2）；新增 `sqlite_ddl_columns()`、`build_inject_url(..., empty_left=True)`（UNION 前插 ` AND 1=2 ` 清空左查询）、`parse_cli_headers()`；`DEFAULT_HEADERS` 固定 `Connection: close`；`Resp.text` 读响应头大小写无关。
- `01_probe/param_scan.py`：逻辑探针自带引号闭合；真假对按 probe 元数据判，不再在 urlencode 过的 URL 里 grep；不再拼出重复参数 `?wllm=1&wllm=...`。
- `02_union/orderby_probe.py`：超时/限流/网关错误返回 unknown 并终止，不再当“SQL 报错”参与二分；闭合引号预检不再带注释。
- `02_union/union_probe.py` / `union_extract.py` / `07_dump/schema_dump.py` / `11_ctf/flag_hunt.py`：UNION 默认清空左查询（防 `LIMIT 0,1` 先取走原记录）；SQLite 列名优先 `pragma_table_info`，DDL 走公共解析器；跳过 `sqlite_%` 内部表；`flag_hunt` 内部分隔符改为 `|||`，不再和外层 `~` 边界冲突。
