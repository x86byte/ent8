#[no_mangle]
pub extern "C" fn dll_compute_digest(seed: u64, rounds: u32) -> u64 {
    let mut x = seed ^ 0xBF58476D1CE4E5B9u64;
    let mut i: u32 = 0;
    while i < rounds {
        x ^= x >> 30; x = x.wrapping_mul(0xBF58476D1CE4E5B9u64);
        x ^= x >> 27; x = x.wrapping_mul(0x94D049BB133111EBu64);
        x ^= x >> 31; x ^= (i as u64).wrapping_mul(0x9E3779B97F4A7C15u64);
        i += 1;
    }
    x
}

#[no_mangle]
pub extern "C" fn dll_transform_buffer(buf: *mut u8, len: u32, seed: u32) -> u32 {
    let mut crc: u32 = !seed;
    let mut i: u32 = 0;
    unsafe {
        while i < len {
            let b = *buf.add(i as usize);
            crc ^= b as u32;
            let mut bit = 0;
            while bit < 8 {
                crc = (crc >> 1) ^ (0xEDB88320u32 & (0u32.wrapping_sub(crc & 1)));
                bit += 1;
            }
            *buf.add(i as usize) = b ^ ((crc.wrapping_mul(131).wrapping_add(i)) as u8);
            i += 1;
        }
    }
    !crc
}
