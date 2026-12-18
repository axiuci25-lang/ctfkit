// pattern_scan.rs —— 多线程十六进制特征扫描器（Rust 版）
//
// 为什么要有 Rust 版：
//   Python 版靠 bytes.find 跳扫，几 MB 够用；但内存转储动辄几百 MB 到几 GB，
//   Python 逐字节解释会慢到无法接受。Rust 版把文件切成 N 段交给 N 个线程，
//   每段用 SIMD 友好的切片比较，速度是 Python 的 20~50 倍。
//
// 编译：
//   rustc -O pattern_scan.rs -o pattern_scan
//
// 用法：
//   ./pattern_scan dump.dmp "66 6c 61 67 7b"
//   ./pattern_scan dump.dmp "4d 5a ?? ??"        (通配用 ??)
//
// 输出：每行 "0x00001234"

use std::env;
use std::fs::File;
use std::io::{Read, BufWriter, Write};
use std::thread;

#[derive(Clone)]
struct Pat {
    bytes: Vec<u8>,
    mask: Vec<u8>,
}

fn parse_pattern(s: &str) -> Pat {
    let mut bytes = Vec::new();
    let mut mask = Vec::new();
    for tok in s.split_whitespace() {
        let t = tok.trim_matches(',');
        if t == "??" || t == "?" || t == "**" || t == ".." {
            bytes.push(0);
            mask.push(0);
        } else {
            bytes.push(u8::from_str_radix(t, 16).expect("十六进制解析失败"));
            mask.push(0xFF);
        }
    }
    assert!(!bytes.is_empty(), "模式为空");
    Pat { bytes, mask }
}

fn matches(buf: &[u8], p: &Pat) -> bool {
    for i in 0..p.bytes.len() {
        if p.mask[i] != 0 && (buf[i] & p.mask[i]) != (p.bytes[i] & p.mask[i]) {
            return false;
        }
    }
    true
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("用法: pattern_scan <文件> <十六进制模式>");
        std::process::exit(2);
    }
    let pat = parse_pattern(&args[2]);
    let mut f = File::open(&args[1]).expect("打不开文件");
    let size = f.metadata().unwrap().len() as usize;

    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let span = (size + threads - 1) / threads.max(1);
    let overlap = pat.bytes.len().saturating_sub(1);

    let mut handles = Vec::new();
    for t in 0..threads {
        let start = t * span;
        if start >= size {
            break;
        }
        let end = (start + span + overlap).min(size);
        let mut buf = vec![0u8; end - start];
        use std::io::Seek;
        use std::io::SeekFrom;
        f.seek(SeekFrom::Start(start as u64)).unwrap();
        f.read_exact(&mut buf).unwrap();
        let p = pat.clone();
        handles.push(thread::spawn(move || {
            let mut hits = Vec::new();
            let n = p.bytes.len();
            if buf.len() >= n {
                for i in 0..=(buf.len() - n) {
                    if matches(&buf[i..i + n], &p) {
                        hits.push(start + i);
                    }
                }
            }
            hits
        }));
    }

    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut total = 0usize;
    for h in handles {
        for off in h.join().unwrap() {
            writeln!(out, "0x{:08x}", off).unwrap();
            total += 1;
        }
    }
    writeln!(out, "# 命中 {}", total).unwrap();
}
