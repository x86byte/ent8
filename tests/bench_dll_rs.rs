#[inline(never)]
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d049bb133111eb);
    x ^= x >> 31;
    x
}

#[no_mangle]
pub extern "C" fn dll_compute_digest(seed: u64, rounds: u32) -> u64 {
    let mut acc = seed ^ 0xCAFEBABE12345678u64 ^ 0x9E3779B97F4A7C15u64;
    for i in 0..rounds {
        let mode = ((acc ^ (i as u64)) & 3) as u32;
        if mode == 0 {
            acc = mix64(acc.wrapping_add((i as u64).wrapping_mul(0x100000001B3)));
        } else if mode == 1 {
            acc = acc.rotate_left(13) ^ 0xA5A55A5A3C3CC3C3u64.wrapping_add(i as u64);
        } else if mode == 2 {
            acc = acc.wrapping_mul(0x5851F42D4C957F2D).wrapping_add(0x14057B7EF767814F);
        } else {
            acc ^= (acc >> 17) ^ (i as u64).wrapping_mul(0x2545F4914F6CDD1D);
        }
    }
    acc
}

#[no_mangle]
pub extern "C" fn dll_transform_buffer(buf: *mut u8, len: u32, key: u32) -> u32 {
    if buf.is_null() {
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts_mut(buf, len as usize) };
    let mut crc: u32 = 0x811C9DC5u32 ^ key;
    for i in 0..slice.len() {
        let mut b = slice[i];
        if (i & 1) == 0 {
            b = (b ^ ((key >> ((i & 3) * 8)) as u8)).wrapping_add((i & 0x1F) as u8);
        } else {
            b = b.rotate_left(3) ^ ((crc & 0xFF) as u8);
        }
        slice[i] = b;
        crc ^= b as u32;
        crc = crc.wrapping_mul(0x01000193);
    }
    crc
}
