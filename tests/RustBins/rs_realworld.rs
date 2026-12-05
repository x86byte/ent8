use std::hint::black_box;
use std::panic::{self, AssertUnwindSafe};
use std::thread;

#[inline(never)]
fn fnv1a(bytes: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

#[inline(never)]
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

trait Op {
    fn calc(&self, v: u64) -> u64;
}
struct Add;
struct Xor;
impl Op for Add { fn calc(&self, v: u64) -> u64 { v.wrapping_add(0x9e3779b97f4a7c15) } }
impl Op for Xor { fn calc(&self, v: u64) -> u64 { v ^ 0xbf58476d1ce4e5b9 } }

#[inline(never)]
fn may_panic(v: i32) -> i32 {
    if v == 7777 { panic!("boom"); }
    v * 3 + 1
}

fn worker(seed: u32) -> u32 {
    let mut s: u64 = 0x12345678u64 ^ (seed as u64);
    let mut acc: u32 = seed;
    for i in 0..2000u32 {
        let v = xorshift64(&mut s);
        acc ^= (v as u32).wrapping_add((v >> 32) as u32).wrapping_add(i);
        acc = acc.rotate_left(5);
    }
    acc
}

fn main() {
    let mut s: u64 = 0xD1B54A32D192ED03;
    let mut vals: Vec<u32> = Vec::with_capacity(1024);
    for _ in 0..1024 { vals.push((xorshift64(&mut s) as u32)); }

    let mut buf = [0u8; 256];
    for i in 0..256usize {
        buf[i] = ((vals[i] ^ (vals[i + 256] >> 8)) & 0xff) as u8;
    }

    vals.sort_unstable();
    let mut sum: u64 = 0;
    for i in (0..vals.len()).step_by(7) { sum = sum.wrapping_add(vals[i] as u64); }

    let ops: [&dyn Op; 2] = [&Add, &Xor];
    let mut v: u64 = 42;
    for i in 0..1000u64 {
        v = ops[(i as usize) & 1].calc(v.wrapping_add(i));
        v = black_box(v);
    }

    let mut caught = 0i32;
    let mut tw = 0i32;
    for i in 0..200i32 {
        let r = panic::catch_unwind(AssertUnwindSafe(|| may_panic(if i == 150 { 7777 } else { i })));
        match r {
            Ok(x) => tw += x,
            Err(_) => caught += 1,
        }
    }

    let mut handles = Vec::new();
    for i in 0..8u32 { handles.push(thread::spawn(move || worker(i))); }
    let mut thread_mix: u32 = 0;
    for h in handles { thread_mix ^= h.join().unwrap(); }

    let hash = fnv1a(&buf);
    println!("rs_ok=1 sum={:016x} v={:016x} caught={} tw={} hash={:08x} thread={:08x}",
        sum, v, caught, tw, hash, thread_mix);
}
