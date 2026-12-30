import type { LabChallenge } from './types';

// 靶场页的「CTF 真题精选」静态资料：只放官方题库/平台入口，不搬运题面与附件。
// 本地热身可跳转 VulnLab 对应关卡（localId）继续练手。

export interface RealCtfPick {
  id: string;
  platform: string;
  title: string;
  category: string;
  difficulty: string;
  desc: string;
  url: string;
  localId?: string;
  localLabel?: string;
}

export const REAL_CTF_PICKS: RealCtfPick[] = [
  {
    id: 'cylab-picoctf',
    platform: 'CyLab Security Academy（原 picoCTF）',
    title: 'CMU 官方挑战库（Challenge Library）',
    category: '全方向',
    difficulty: '入门 → 进阶',
    desc: '卡内基梅隆大学维护的免费题库，500+ 历年 picoCTF 与原创题，覆盖 Web / Crypto / Reverse / Pwn / Forensics，支持按专题和难度筛选。',
    url: 'https://www.cylabacademy.org/learners.html',
    localId: 'base64',
    localLabel: '先热身：Base64'
  },
  {
    id: 'otw-bandit',
    platform: 'OverTheWire',
    title: 'Bandit：零基础 Linux / Shell 闯关',
    category: '基础',
    difficulty: '入门',
    desc: '通过 SSH 逐关解锁，练熟命令行、文件权限与信息查找；没有本地靶场时也能从第一关开始。',
    url: 'https://overthewire.org/wargames/bandit/',
    localId: 'robots',
    localLabel: '先热身：robots.txt'
  },
  {
    id: 'portswigger-web',
    platform: 'PortSwigger',
    title: 'Web Security Academy（Burp 官方实验室）',
    category: 'Web',
    difficulty: '入门 → 高阶',
    desc: 'Burp Suite 团队制作的免费 Web 安全课程与可交互实验环境，SQLi / XSS / SSRF / 文件上传 / 认证绕过等主题齐全。',
    url: 'https://portswigger.net/web-security',
    localId: 'sqli_union',
    localLabel: '先热身：SQLi 联合查询'
  },
  {
    id: 'ctfhub-skilltree',
    platform: 'CTFHub',
    title: '技能树：分模块刷题路线',
    category: 'Web',
    difficulty: '入门 → 进阶',
    desc: '按知识点组织题目与配套 Writeup，适合按「信息泄露 → SQL 注入 → 文件上传 → 命令注入」顺序系统刷题。',
    url: 'https://www.ctfhub.com/',
    localId: 'xss',
    localLabel: '先热身：反射型 XSS'
  },
  {
    id: 'xctf-adworld',
    platform: '攻防世界 · XCTF',
    title: '新手区与历年赛事真题',
    category: '综合',
    difficulty: '入门 → 进阶',
    desc: '题型覆盖 Web / Reverse / Crypto / Pwn / Misc，新手区分类清晰，适合作为本地靶场之后的真题过渡。',
    url: 'https://adworld.xctf.org.cn/?lang=zh',
    localId: 'cookie',
    localLabel: '先热身：Cookie 越权'
  },
  {
    id: 'nssctf',
    platform: 'NSSCTF',
    title: '题库 / 比赛复现 / Writeup 社区',
    category: '综合',
    difficulty: '入门 → 进阶',
    desc: '高校赛事复现与公开真题较多，覆盖方向广，适合找同类型题目做二次练习。',
    url: 'https://www.nssctf.cn/',
    localId: 'rev_xor_gate',
    localLabel: '先热身：单字节异或'
  },
  {
    id: 'buuctf',
    platform: 'BUUCTF',
    title: '历年 CTF 真题聚合',
    category: '综合',
    difficulty: '简单 → 高阶',
    desc: '聚合大量历年赛事原题（Web / Misc / Crypto / Reverse / Pwn），适合在掌握本地基础后按方向找题刷。',
    url: 'https://buuoj.cn/',
    localId: 'pwn_ret2win_mock',
    localLabel: '先热身：ret2win 偏移'
  }
];


/** 浏览器预览 / 单元测试用的少量真实关卡摘录（非 Mock 演示时从本地 /challenges 拉取全部 54 关） */
export const DEMO_LAB_CHALLENGES: LabChallenge[] = [
  { id: 'sqli_union', title: '酒馆点单：给我来 3 列（联合查询）', category: 'SQL 注入', difficulty: '进阶', path: '/vuln/get?id=1', story: '酒馆老板把菜单拼进了 SQL，还拍胸脯说「本店菜单只有 3 列，多一列都不给」。可他忘了，账本 secrets 表和菜单在同一个数据库里。', hint: 'id 没过滤：先 ORDER BY 二分试列数（≤3），再 UNION SELECT 1,2,3 或把第 3 列换成子查询查 users.flag / secrets.value。阶段 2：secrets 表 name=\'stage2\' 还藏着 Boss 宝箱。', stages: 2, guide: '/guide/sqli_union' },
  { id: 'sqli_err', title: '报错比嘴还快（报错注入）', category: 'SQL 注入', difficulty: '进阶', path: '/vuln/err?id=1', story: '这个后台一被问烦就把数据库的牢骚全喷到页面上——它嘴上说「语法错误」，其实把答案也夹在牢骚里了。', hint: '用 extractvalue(1,concat(0x7e,(查询语句))) 让结果出现在 XPATH 报错里；阶段 2 读 secrets 表 name=\'stage2\'。', stages: 2, guide: '/guide/sqli_err' },
  { id: 'nosql', title: 'Mongo 也怕「不等于」（NoSQL 绕过）', category: '注入与绕过', difficulty: '简单', path: '/vuln/nosql?user=admin', story: '保安问：「你是 admin 吗？」你说：「我不等于不存在。」保安沉默三秒，放你进去了。', hint: 'user[$ne]=1 或 user[$regex]=^admin 都能绕过登录；阶段 2：换 $regex 操作符会弹出隐藏抽屉。', stages: 2, guide: '/guide/nosql' },
  { id: 'xss', title: '会说话的公告牌（反射型 XSS）', category: '注入与绕过', difficulty: '简单', path: '/vuln/xss?q=hi', story: '村口公告牌会把你的留言一字不改地贴出来，连 <script> 也照单全收——公告牌表示：我只是个传话筒。', hint: 'q 参数直接回显进 HTML：先试 <script>alert(1)</script>；阶段 2：把 document.cookie 塞进 payload 偷管理员饼干。', stages: 2, guide: '/guide/xss' },
  { id: 'robots', title: '村口黑板上的禁止清单（robots.txt）', category: '信息泄露', difficulty: '入门', path: '/robots.txt', story: '村长在村口立了块 robots.txt，特意写了「游客止步」，生怕别人不知道那里有东西。', hint: '看 /robots.txt 里 Disallow 了什么路径，直接访问那个路径。', stages: 1, guide: '/guide/robots' },
  { id: 'headers', title: '响应头里夹了张小纸条', category: '信息泄露', difficulty: '入门', path: '/easy/headers', story: '页面正文干干净净，但 HTTP 响应头里似乎有人用铅笔写了点什么。', hint: '看响应头（curl -i / 抓包 / 浏览器开发者工具），找 X-Flag。', stages: 1, guide: '/guide/headers' },
  { id: 'cookie', title: '饼干里写着管理员身份', category: '逻辑与权限', difficulty: '简单', path: '/easy/cookie', story: '网站判断你是不是管理员的标准，居然是你浏览器里那块叫 cookie 的小饼干。', hint: '先看响应头 Set-Cookie: admin=0，再带 Cookie: admin=1 重发请求（浏览器 F12 或 curl -H）。', stages: 1, guide: '/guide/cookie' },
  { id: 'idor', title: '换个工号就能看老板档案（IDOR）', category: '逻辑与权限', difficulty: '简单', path: '/easy/idor?uid=1', story: '系统只检查「你登录了没」，不检查「这个工号是不是你的」，于是 uid 数字成了万能钥匙。', hint: 'uid=1 是普通用户，试试 uid=0。', stages: 1, guide: '/guide/idor' },
  { id: 'base64', title: '一串看起来很眼熟的乱码（Base64）', category: '编码与弱口令', difficulty: '入门', path: '/easy/base64', story: '页面贴了张纸条：ZmxhZ3ti...，末尾的等号像极了它在说「我只是被 base64 了一下」。', hint: '把页面上的字符串做 base64 解码。', stages: 1, guide: '/guide/base64' },
  { id: 'rot13', title: '字母集体挪了 13 个座位（ROT13）', category: '编码与弱口令', difficulty: '入门', path: '/easy/rot13', story: '古早的加密仪式：所有字母往后挪 13 位，s 变成 f，y 变成 l……', hint: '对页面上的字符串做 ROT13 解码。', stages: 1, guide: '/guide/rot13' },
  { id: 'rev_xor_gate', title: '异或门禁：门卫只认一把钥匙', category: 'Reverse', difficulty: '入门', path: '/challenge/rev_xor_gate', story: '村口门禁换成了新脚本：它把正确的 flag 每个字节都异或上同一把 0–255 的钥匙，再把结果写成 hex 存起来。门卫拍着胸脯说：「钥匙绝对猜不到！」——可你连 flag 的格式都知道。', hint: '下载 gate.py，利用 flag 格式已知以字母 f 开头反推出单字节钥匙（或直接 0..255 枚举），把 DATA 里的 hex 异或回来就是答案。', stages: 1, guide: '/guide/rev_xor_gate' },
  { id: 'misc_png_tail', title: '图片减肥失败', category: 'Misc', difficulty: '入门', path: '/challenge/misc_png_tail', story: '一张平平无奇的 2×2 小图片，文件大小却比像素多出好几十字节。图片查看器说一切正常，但 IEND 后面好像粘了一张小纸条。', hint: '下载 photo.png，用 misc_eof_scan 或直接看文件末尾（IEND 之后）即可找到隐藏字符串，按 flag 大括号包住小纸条内容提交。', stages: 1, guide: '/guide/misc_png_tail' },
  { id: 'crypto_caesar_tea', title: '凯撒茶摊的暗号', category: 'Crypto', difficulty: '入门', path: '/challenge/crypto_caesar_tea', story: '村口茶摊老板把暗号每个字母都往后挪了同样的位子，还得意地说「这叫加密」。可挪 7 位的老把戏，连小学生都能挪回来。', hint: '下载 cipher.txt，对字母暴力尝试 0–25 位移（ROT/凯撒），找到能读成 flag 大括号格式的那一行（提示：老板习惯挪 7 位）。', stages: 1, guide: '/guide/crypto_caesar_tea' },
  { id: 'pwn_ret2win_mock', title: '第一个偏移', category: 'Pwn', difficulty: '入门', path: '/challenge/pwn_ret2win_mock', story: '模拟器里缓冲区只有 32 字节，后面还压着 8 字节保存的 rbp，再往后才是返回地址。隔壁藏着 win(0x401234)，算准偏移就能请它出来。', hint: '下载 ret2win.py 看 BUF/SAVED_RBP/WIN 常量：offset = 32 + 8 = 40；运行 python ret2win.py --offset 40 --win 0x401234 得到 flag。', stages: 1, guide: '/guide/pwn_ret2win_mock' }
];
