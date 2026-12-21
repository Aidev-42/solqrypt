// Compile-only reachability probe. No Solana entrypoint, no deployable output.
#![no_std]
mod check;

#[no_mangle]
pub fn check(key: &[u8; 1952], message: &[u8; 162], sig: &[u8; 3309]) -> bool {
    check::verify(key, message, sig)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
