extern "C" {
    fn low_verify(key: *const u8, message: *const u8, signature: *const u8) -> i32;
}
pub fn verify(key: &[u8;1952],message:&[u8;162],signature:&[u8;3309])->bool {
    // SAFETY: the C wrapper only reads these exact lengths during this call.
    unsafe { low_verify(key.as_ptr(),message.as_ptr(),signature.as_ptr()) == 0 }
}
