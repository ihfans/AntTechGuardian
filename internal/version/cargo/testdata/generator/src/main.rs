// SPDX-License-Identifier: AGPL-3.0-or-later

// Generates a differential corpus for Cargo version requirements with the
// semver crate. Deterministic xorshift PRNG.
use semver::{Version, VersionReq};
use std::fmt::Write as _;

struct Rng(u32);
impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        (self.0 as usize) % n
    }
    fn pick<'a>(&mut self, a: &[&'a str]) -> &'a str {
        a[self.next(a.len())]
    }
}

fn q(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32).unwrap(),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let n: usize = args.get(1).map(|s| s.parse().unwrap()).unwrap_or(3000);
    let seed: u32 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(0x5eed1234);
    let mut r = Rng(seed);
    let nums = ["0", "1", "2", "3", "10", "0", "1", "2", "3", "4", "01", "x", "X", "*", "18446744073709551615", "18446744073709551616"];
    let vnums = ["0", "1", "2", "3", "10", "0", "1", "2", "01", "18446744073709551615", "18446744073709551616"];
    let pres = ["", "", "", "", "", "-0", "-alpha", "-alpha.1", "-beta.2", "-rc.1", "-1", "-01", "-01a", "-", "-a..b"];
    let builds = ["", "", "", "+build", "+b.1", "+001", "+"];
    let ops = ["", "", "=", ">", ">=", "<", "<=", "~", "^", "> ", ">= ", "~ ", "^ ", "=>", "~>", "=="];
    let seps = [", ", ", ", ", ", ",", " , ", " ", " || "];
    let mut reqs = Vec::new();
    for _ in 0..n {
        let k = 1 + r.next(3);
        let mut s = String::new();
        if r.next(8) == 0 {
            s.push_str(r.pick(&[" ", "  "]));
        }
        for i in 0..k {
            if i > 0 {
                s.push_str(r.pick(&seps));
            }
            s.push_str(r.pick(&ops));
            let parts = 1 + r.next(3);
            s.push_str(r.pick(&nums));
            for _ in 1..parts {
                s.push('.');
                s.push_str(r.pick(&nums));
            }
            if parts == 3 {
                s.push_str(r.pick(&pres));
                s.push_str(r.pick(&builds));
            }
        }
        if r.next(8) == 0 {
            s.push_str(r.pick(&[" ", "  ", ",", "\t"]));
        }
        reqs.push(s);
    }
    let tv = |r: &mut Rng| -> String {
        let n = ["0", "1", "2", "3", "4", "10"];
        let mut s = format!("{}.{}.{}", r.pick(&n), r.pick(&n), r.pick(&n));
        if r.next(3) == 0 {
            s.push_str(r.pick(&["-0", "-alpha", "-alpha.1", "-beta.2", "-rc.1", "-1", "-01a", "-x"]));
        }
        if r.next(6) == 0 {
            s.push_str("+build");
        }
        s
    };
    let mut out = String::from("{\"generator\": \"semver crate 1.0.28\",\n\"reqs\": [\n");
    for (i, s) in reqs.iter().enumerate() {
        if i > 0 {
            out.push_str(",\n");
        }
        match VersionReq::parse(s) {
            Ok(req) => {
                let mut tests = Vec::new();
                for _ in 0..8 {
                    let v = tv(&mut r);
                    let m = req.matches(&Version::parse(&v).unwrap());
                    tests.push(format!("[{},{}]", q(&v), m));
                }
                write!(out, "{{\"req\":{},\"want\":{},\"tests\":[{}]}}", q(s), q(&req.to_string()), tests.join(",")).unwrap();
            }
            Err(_) => write!(out, "{{\"req\":{},\"want\":null,\"tests\":[]}}", q(s)).unwrap(),
        }
    }
    out.push_str("\n],\n\"versions\": [\n");
    let mut valid = Vec::new();
    for i in 0..1000 {
        if i > 0 {
            out.push_str(",\n");
        }
        let mut s = format!("{}.{}.{}{}{}", r.pick(&vnums), r.pick(&vnums), r.pick(&vnums), r.pick(&pres), r.pick(&builds));
        if r.next(8) == 0 {
            s = format!("{}{}", r.pick(&["v", " ", "="]), s);
        }
        match Version::parse(&s) {
            Ok(v) => {
                valid.push(s.clone());
                write!(out, "{{\"version\":{},\"want\":{}}}", q(&s), q(&v.to_string())).unwrap()
            }
            Err(_) => write!(out, "{{\"version\":{},\"want\":null}}", q(&s)).unwrap(),
        }
    }
    out.push_str("\n],\n\"compares\": [\n");
    for i in 0..1000 {
        if i > 0 {
            out.push_str(",\n");
        }
        let a = &valid[r.next(valid.len())];
        let b = &valid[r.next(valid.len())];
        let c = Version::parse(a).unwrap().cmp_precedence(&Version::parse(b).unwrap()) as i8;
        write!(out, "{{\"a\":{},\"b\":{},\"want\":{}}}", q(a), q(b), c).unwrap();
    }
    out.push_str("\n]}\n");
    print!("{}", out);
}
