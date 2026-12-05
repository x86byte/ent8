use std::panic;
use std::thread;

const SHA256_K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

#[inline(never)]
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    let bitlen = (data.len() as u64) * 8;
    msg.extend_from_slice(&bitlen.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

#[inline(never)]
fn lz_compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < input.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        let win = i.saturating_sub(255);
        for j in win..i {
            let mut l = 0usize;
            while l < 63 && i + l < input.len() && input[j + l] == input[i + l] {
                l += 1;
            }
            if l >= 4 && l > best_len {
                best_len = l;
                best_dist = i - j;
            }
        }
        if best_len >= 4 {
            out.push(0x80u8 | (best_len as u8));
            out.push(best_dist as u8);
            i += best_len;
        } else {
            let start = i;
            let mut lit = 0usize;
            while lit < 127 && i < input.len() {
                i += 1;
                lit += 1;
                if i + 4 <= input.len() && input[i] == input[i - 1] && input[i] == input[i + 1] {
                    break;
                }
            }
            out.push(lit as u8);
            out.extend_from_slice(&input[start..start + lit]);
        }
    }
    out
}

#[inline(never)]
fn lz_decompress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < input.len() {
        let tag = input[i];
        i += 1;
        if (tag & 0x80) != 0 {
            let len = (tag & 0x7F) as usize;
            let dist = input[i] as usize;
            i += 1;
            let base = out.len() - dist;
            for k in 0..len {
                let b = out[base + k];
                out.push(b);
            }
        } else {
            let len = tag as usize;
            out.extend_from_slice(&input[i..i + len]);
            i += len;
        }
    }
    out
}

#[inline(never)]
fn eval_opcode(op: u8, acc: u64, arg: u64) -> u64 {
    match op {
        0 => acc.wrapping_add(arg),
        1 => acc.wrapping_sub(arg),
        2 => acc ^ arg.rotate_left(7),
        3 => acc.wrapping_mul(arg | 1),
        4 => acc.rotate_left((arg & 31) as u32),
        5 => acc.rotate_right((arg & 31) as u32) ^ 0xA5A55A5Au64,
        6 => (acc | arg).wrapping_sub(acc & arg),
        7 => acc.wrapping_add(arg.wrapping_mul(0x9E3779B97F4A7C15)),
        _ => acc ^ 0xFF,
    }
}

fn main() {
    let mut handles = Vec::new();
    for t in 0..4u64 {
        handles.push(thread::spawn(move || -> u64 {
            let mut data = vec![0u8; 2048];
            for i in 0..data.len() {
                data[i] = (((i / 8) * 13 + (t as usize) * 37 + (i % 11)) & 0xFF) as u8;
            }
            let comp = lz_compress(&data);
            let decomp = lz_decompress(&comp);
            assert_eq!(decomp, data);
            let h1 = sha256(&comp);
            let h2 = sha256(&decomp);
            let mut acc = 0u64;
            for i in 0..32 {
                acc = acc.wrapping_mul(131).wrapping_add(h1[i] as u64) ^ ((h2[i] as u64) << (i & 7));
            }
            acc ^ (comp.len() as u64)
        }));
    }
    let mut combined = 0xDEADBEEFCAFEBABEu64;
    for h in handles {
        combined ^= h.join().unwrap();
    }
    for i in 0..1000u64 {
        combined = eval_opcode((i & 7) as u8, combined, i.wrapping_mul(0x5851F42D4C957F2D));
    }
    let caught = panic::catch_unwind(|| {
        panic!("realworld unwind probe");
    }).is_err() as u32;
    println!("realworld_rs ok=1 caught={} combined={:016x}", caught, combined);
}
