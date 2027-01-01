# CTFkit 2.0 真题回归集结果

- 生成时间（UTC）：2027-01-01T02:04:52Z
- 套件：`ctfkit-v2-real-challenge-regression` v1.0.0（schema 1）
- 资产校验：20 题 / 26 文件 / 5,395,998 B（5.15 MB）/ 上限 104,857,600 B（100 MB）
- 本次执行：20 题，**20 通过 / 0 失败**，耗时 23.06s

## 结果明细

| 方向 | 题目（赛事） | 模式 | 预期基线 | 实测摘要 | 结果 | 耗时(ms) |
|---|---|---|---|---|---|---|
| crypto | 13（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=crypto_triage; flag=picoCTF{not_too_bad_of_a_problem} | ✅ PASS | 668 |
| crypto | Easy1（picoCTF 2019） | attachment:auto | done + 2 facts(crypto.kind, crypto.encoding_chain) | status=done; chain=crypto_triage | ✅ PASS | 1080 |
| crypto | john_pollard（picoCTF 2019） | attachment:auto | done + 2 facts(crypto.kind, crypto.encoding_chain) | status=done; chain=crypto_triage | ✅ PASS | 1120 |
| crypto | caesar（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=crypto_triage; flag=picoCTF{crossingtherubiconzaqjsscr} | ✅ PASS | 608 |
| crypto | miniRSA（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=crypto_triage; flag=picoCTF{n33d_a_lArg3r_e_ccaa7776} | ✅ PASS | 537 |
| misc | What Lies Within（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=misc_triage; flag=picoCTF{h1d1ng_1n_th3_b1t5} | ✅ PASS | 776 |
| misc | So Meta（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=misc_triage; flag=picoCTF{s0_m3ta_dc38ce45} | ✅ PASS | 428 |
| misc | Glory of the Garden（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=misc_triage; flag=picoCTF{more_than_m33ts_the_3y31e0af5C7} | ✅ PASS | 711 |
| reverse | vault-door-1（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 706 |
| reverse | Need For Speed（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 644 |
| reverse | droids0（picoCTF 2019） | attachment:auto | done + 1 facts(rev.kind) | status=done; chain=reverse_format | ✅ PASS | 1062 |
| reverse | reverse_cipher（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 624 |
| traffic | PcapPoisoning（picoCTF 2023） | attachment:auto | flag_found + flag | status=flag_found; chain=traffic_triage; flag=picoCTF{P64P_4N4L7S1S_SU55355FUL_4d72dfcc} | ✅ PASS | 430 |
| traffic | shark on wire 1（picoCTF 2019） | attachment:auto | done + 6 facts(traffic.format, traffic.packets, traffic.services) | status=done; chain=traffic_triage | ✅ PASS | 1992 |
| traffic | shark on wire 2（picoCTF 2019） | attachment:auto | done + 6 facts(traffic.format, traffic.packets, traffic.services) | status=done; chain=traffic_triage | ✅ PASS | 2271 |
| pwn | seed-sPRiNG（picoCTF 2019） | decision | needs_decision(pwn_strategy) → done(choose=pwn-use-ret2text) | status=done; chain=pwn_triage | ✅ PASS | 1674 |
| pwn | sice_cream（picoCTF 2019） | decision | needs_decision(pwn_strategy) → done(choose=pwn-use-ret2libc) | status=done; chain=pwn_triage | ✅ PASS | 2075 |
| pwn | zero_to_hero（picoCTF 2019） | decision | needs_decision(pwn_strategy) → done(choose=pwn-use-ret2libc) | status=done; chain=pwn_triage | ✅ PASS | 2321 |
| web | Irish-Name-Repo 1（picoCTF 2019） | target:sqli | flag_found + flag | status=flag_found; chain=sqli; flag=picoCTF{s0m3_SQL_c218b685} | ✅ PASS | 2091 |
| web | emoji-browser（SunshineCTF 2021） | target:lfi | flag_found + flag | status=flag_found; chain=lfi; flag=sun{why_th3_h3cc_1s_th1s_a_c_str1ng} | ✅ PASS | 1232 |

## 口径说明

- 回归基于 `ctfkit-core plan --json` 的确定性断言：`status`、`chain`、`flag`（如有）、`facts_map` 关键事实、关键 action 及 Pwn 模板产物；不依赖 LLM 或网络。
- Pwn 为两段式：先断言 `needs_decision` + `pwn_strategy` 三个选项，再用 `--choose` 断言 `done` 与 `scripts/exp.py` 产物。
- Web 为离线本地 replay harness（仅监听 `127.0.0.1` 临时端口，约 1 秒内结束）；原题来源、动态 flag 固定方式与许可说明见 `README.md` 与 `manifest.json`。
- 完整来源、commit、sha256 与每题备注见 `manifest.json`；机器可读结果可由 `--report` 输出。
