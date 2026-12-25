// Crackme 03 — Rust Sigil (Hard, Rust x64, TLS + lazy strings + panic unwind)
// Usage: 03_rust_sigil_x64.ent8.exe SIGIL-XXXX-YYYY-ZZZZ

use std::env;
use std::panic;

#[inline(never)]
fn parse_sigil(input: &str) -> Result<(u16, u16, u16), &'static str> {
    let parts: Vec<&str> = input.split('-').collect();
    if parts.len() != 4 || parts[0] != "SIGIL" {
        return Err("bad prefix");
    }
    if parts[1].len() != 4 || parts[2].len() != 4 || parts[3].len() != 4 {
        return Err("bad segment length");
    }
    let p0 = u16::from_str_radix(parts[1], 16).map_err(|_| "bad hex 0")?;
    let p1 = u16::from_str_radix(parts[2], 16).map_err(|_| "bad hex 1")?;
    let p2 = u16::from_str_radix(parts[3], 16).map_err(|_| "bad hex 2")?;
    Ok((p0, p1, p2))
}

#[inline(never)]
fn verify_stage_a(p0: u16) -> bool {
    let v = (p0 as u32 * 4099u32 + 1337u32) % 65521u32;
    v == 0xDEAD
}

#[inline(never)]
fn verify_stage_b(p0: u16, p1: u16) -> bool {
    let mut b = (((p0 as u32) << 16) | (p1 as u32)) ^ 0xA5A5_5A5A;
    b = b.rotate_left(9);
    b = b.wrapping_mul(0x045D_9F3B) ^ (b >> 16);
    b == 0x41AD_B790
}

#[inline(never)]
fn verify_stage_c(p0: u16, p1: u16, p2: u16) -> bool {
    let mut s0 = p0 ^ 0x1234;
    let mut s1 = p1 ^ 0x5678;
    let mut s2 = p2 ^ 0x9ABC;
    for _ in 0..4 {
        s0 = s0.wrapping_add(s1);
        s2 = (s2 ^ s0).rotate_left(5);
        s1 = s1.wrapping_add(s2);
        s0 = (s0 ^ s1).rotate_left(7);
    }
    let fold = ((s0 as u32) << 16) | (s2 as u32);
    fold == 0xD2D5_6715
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        println!("usage: 03_rust_sigil_x64.ent8 SIGIL-XXXX-YYYY-ZZZZ");
        std::process::exit(2);
    }

    let ok = panic::catch_unwind(|| {
        let (p0, p1, p2) = match parse_sigil(&args[1]) {
            Ok(vals) => vals,
            Err(_) => panic!("parse_error"),
        };
        verify_stage_a(p0) && verify_stage_b(p0, p1) && verify_stage_c(p0, p1, p2)
    });

    match ok {
        Ok(true) => {
            println!("SIGIL ACCEPTED");
            std::process::exit(0);
        }
        Ok(false) => {
            println!("SIGIL REJECTED");
            std::process::exit(1);
        }
        Err(_) => {
            println!("MALFORMED SIGIL");
            std::process::exit(1);
        }
    }
}
