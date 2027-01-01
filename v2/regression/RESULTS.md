# CTFkit 2.0 真题回归集结果

- 生成时间（UTC）：2027-01-01T02:46:12Z
- 套件：`ctfkit-v2-real-challenge-regression` v1.1.0（schema 1）
- 资产校验：30 题 / 36 文件 / 5,576,613 B（5.32 MB）/ 上限 104,857,600 B（100 MB）
- 本次执行：30 题，**30 通过 / 0 失败**，耗时 47.89s

## 结果明细

| 方向 | 题目（赛事） | 模式 | 预期基线 | 实测摘要 | 结果 | 耗时(ms) |
|---|---|---|---|---|---|---|
| crypto | 13（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=crypto_triage; flag=picoCTF{not_too_bad_of_a_problem} | ✅ PASS | 640 |
| crypto | Easy1（picoCTF 2019） | attachment:auto | done + 2 facts(crypto.kind, crypto.encoding_chain) | status=done; chain=crypto_triage | ✅ PASS | 1100 |
| crypto | john_pollard（picoCTF 2019） | attachment:auto | done + 2 facts(crypto.kind, crypto.encoding_chain) | status=done; chain=crypto_triage | ✅ PASS | 1437 |
| crypto | caesar（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=crypto_triage; flag=picoCTF{crossingtherubiconzaqjsscr} | ✅ PASS | 895 |
| crypto | miniRSA（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=crypto_triage; flag=picoCTF{n33d_a_lArg3r_e_ccaa7776} | ✅ PASS | 954 |
| crypto | Mr-Worldwide（picoCTF 2019） | attachment:auto | done + 2 facts(crypto.kind, crypto.encoding_chain) | status=done; chain=crypto_triage | ✅ PASS | 1403 |
| crypto | The Numbers（picoCTF 2019） | attachment:auto | done + 2 facts(misc.kind, misc.magic) | status=done; chain=misc_triage | ✅ PASS | 2069 |
| crypto | Flags（picoCTF 2019） | attachment:auto | done + 2 facts(misc.kind, misc.magic) | status=done; chain=misc_triage | ✅ PASS | 2194 |
| misc | What Lies Within（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=misc_triage; flag=picoCTF{h1d1ng_1n_th3_b1t5} | ✅ PASS | 1256 |
| misc | So Meta（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=misc_triage; flag=picoCTF{s0_m3ta_dc38ce45} | ✅ PASS | 678 |
| misc | Glory of the Garden（picoCTF 2019） | attachment:auto | flag_found + flag | status=flag_found; chain=misc_triage; flag=picoCTF{more_than_m33ts_the_3y31e0af5C7} | ✅ PASS | 1081 |
| misc | unzip（picoCTF 2019） | attachment:auto | done + 2 facts(misc.kind, misc.magic) | status=done; chain=misc_triage | ✅ PASS | 1379 |
| reverse | vault-door-1（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 974 |
| reverse | Need For Speed（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 1044 |
| reverse | droids0（picoCTF 2019） | attachment:auto | done + 1 facts(rev.kind) | status=done; chain=reverse_format | ✅ PASS | 1590 |
| reverse | reverse_cipher（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 1106 |
| reverse | asm1（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 994 |
| reverse | asm2（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 1082 |
| reverse | Forky（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 962 |
| reverse | vault-door-3（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 1024 |
| reverse | vault-door-training（picoCTF 2019） | attachment:auto | done + 2 facts(rev.kind, rev.compiler) | status=done; chain=reverse_format | ✅ PASS | 960 |
| traffic | PcapPoisoning（picoCTF 2023） | attachment:auto | flag_found + flag | status=flag_found; chain=traffic_triage; flag=picoCTF{P64P_4N4L7S1S_SU55355FUL_4d72dfcc} | ✅ PASS | 752 |
| traffic | shark on wire 1（picoCTF 2019） | attachment:auto | done + 6 facts(traffic.format, traffic.packets, traffic.services) | status=done; chain=traffic_triage | ✅ PASS | 2772 |
| traffic | shark on wire 2（picoCTF 2019） | attachment:auto | done + 6 facts(traffic.format, traffic.packets, traffic.services) | status=done; chain=traffic_triage | ✅ PASS | 3095 |
| pwn | seed-sPRiNG（picoCTF 2019） | decision | needs_decision(pwn_strategy) → done(choose=pwn-use-ret2text) | status=done; chain=pwn_triage | ✅ PASS | 2620 |
| pwn | sice_cream（picoCTF 2019） | decision | needs_decision(pwn_strategy) → done(choose=pwn-use-ret2libc) | status=done; chain=pwn_triage | ✅ PASS | 3199 |
| pwn | zero_to_hero（picoCTF 2019） | decision | needs_decision(pwn_strategy) → done(choose=pwn-use-ret2libc) | status=done; chain=pwn_triage | ✅ PASS | 3112 |
| web | Irish-Name-Repo 1（picoCTF 2019） | target:sqli | flag_found + flag | status=flag_found; chain=sqli; flag=picoCTF{s0m3_SQL_c218b685} | ✅ PASS | 2876 |
| web | emoji-browser（SunshineCTF 2021） | target:lfi | flag_found + flag | status=flag_found; chain=lfi; flag=sun{why_th3_h3cc_1s_th1s_a_c_str1ng} | ✅ PASS | 1726 |
| web | Irish-Name-Repo 2（picoCTF 2019） | target:sqli | flag_found + flag | status=flag_found; chain=sqli; flag=picoCTF{m0R3_SQL_plz_4273553e} | ✅ PASS | 2898 |

## 口径说明

- 回归基于 `ctfkit-core plan --json` 的确定性断言：`status`、`chain`、`flag`（如有）、`facts_map` 关键事实、关键 action 及 Pwn 模板产物；不依赖 LLM 或网络。
- Pwn 为两段式：先断言 `needs_decision` + `pwn_strategy` 三个选项，再用 `--choose` 断言 `done` 与 `scripts/exp.py` 产物。
- Web 为离线本地 replay harness（仅监听 `127.0.0.1` 临时端口，约 1 秒内结束）；原题来源、动态 flag 固定方式与许可说明见 `README.md` 与 `manifest.json`。
- 完整来源、commit、sha256 与每题备注见 `manifest.json`；机器可读结果可由 `--report` 输出。
