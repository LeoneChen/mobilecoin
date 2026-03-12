// 告诉编译器不生成 main()，由 libFuzzer 提供 main()
#![no_main]

//! MobileCoin 共识 enclave 的 fuzz target（每轮重建 enclave 版本）
//!
//! 每次 libFuzzer 调用时：
//!   1. 创建新 enclave 并初始化（干净状态，保证可复现）
//!   2. 将 fuzz 数据喂给 mobileenclave_call ECALL
//!   3. enclave drop → sgx_destroy_enclave → .fini_array →
//!      sancov_dump_to_mirror 直接将计数器 OR 写入 MIRROR_ADDR，libFuzzer
//!      从该地址感知覆盖率增量
//!
//! 首次调用时通过 `size -A` 读取 enclave ELF 的 __sancov_cntrs 段大小，
//! 用 mmap MAP_FIXED 在固定地址 MIRROR_ADDR 分配 mirror buffer，
//! 并注册给 libFuzzer 的 __sanitizer_cov_8bit_counters_init。

use ::libc::{mmap, MAP_ANONYMOUS, MAP_FAILED, MAP_FIXED, MAP_PRIVATE, PROT_READ, PROT_WRITE};
use libfuzzer_sys::fuzz_target;
use mc_sgx_types::*;
use mc_sgx_urts::SgxEnclave;
use std::{path::PathBuf, sync::OnceLock};

// 强制链接 mc_sgx_urts，防止 OCALL 符号被 linker GC 掉
extern crate mc_sgx_urts;

// ── libFuzzer 覆盖率注册接口
// ──────────────────────────────────────────────────
extern "C" {
    /// libFuzzer 提供：将 [start, stop) 注册为 8-bit 计数器覆盖率数组。
    fn __sanitizer_cov_8bit_counters_init(start: *mut u8, stop: *mut u8);
}

/// host 侧 mirror buffer 固定映射地址，与 enclave 端 MIRROR_ADDR 一致。
const MIRROR_ADDR: usize = 0x0060_0000_0000_0000;

static MIRROR_REGISTERED: OnceLock<()> = OnceLock::new();

// ── 工具函数 ──────────────────────────────────────────────────────────────────

fn get_enclave_path() -> PathBuf {
    if let Ok(p) = std::env::var("ENCLAVE_PATH") {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(mc_consensus_enclave::ENCLAVE_FILE);
            if p.exists() {
                return p;
            }
        }
    }
    PathBuf::from(mc_consensus_enclave::ENCLAVE_FILE)
}

/// 通过 `size -A` 读取 enclave ELF 中 __sancov_cntrs 段的字节大小。
/// 返回 0 表示未找到（enclave 未插桩或 size 命令不可用）。
fn read_sancov_cntrs_size(enclave_path: &PathBuf) -> usize {
    let out = std::process::Command::new("size")
        .args(["-A", enclave_path.to_str().unwrap_or("")])
        .output();
    let out = match out {
        Ok(o) => o,
        Err(_) => return 0,
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if line.contains("__sancov_cntrs") {
            // 格式: "__sancov_cntrs   <size>   <addr>"
            if let Some(sz) = line.split_whitespace().nth(1) {
                return sz.parse().unwrap_or(0);
            }
        }
    }
    0
}

/// 创建一个新的 enclave 实例，返回 SgxEnclave（Drop 时自动销毁）。
/// 不发送 EnclaveInit，让 fuzz 数据覆盖全部路径（包括初始化本身）。
fn create_enclave(path: &PathBuf) -> SgxEnclave {
    let mut launch_token: sgx_launch_token_t = [0; 1024];
    let mut launch_token_updated: i32 = 0;
    let mut misc_attr = sgx_misc_attribute_t {
        secs_attr: sgx_attributes_t { flags: 0, xfrm: 0 },
        misc_select: 0,
    };
    SgxEnclave::create(
        path,
        1, // debug=1
        &mut launch_token,
        &mut launch_token_updated,
        &mut misc_attr,
    )
    .expect("Failed to create enclave")
}

/// 向 enclave 发送一次 ECALL，静默忽略所有 SGX 错误码。
fn raw_ecall(eid: sgx_enclave_id_t, data: &[u8]) {
    let mut outbuf = vec![0u8; 256 * 1024];
    let mut outbuf_used: usize = 0;
    let mut retry_id: u64 = 0;
    let mut retval = sgx_status_t::SGX_SUCCESS;
    unsafe {
        mc_consensus_enclave::mobileenclave_call(
            eid,
            &mut retval,
            data.as_ptr(),
            data.len(),
            outbuf.as_mut_ptr(),
            outbuf.len(),
            &mut outbuf_used,
            &mut retry_id,
        );
    }
}

// ── fuzz 入口
// ─────────────────────────────────────────────────────────────────

fuzz_target!(|data: &[u8]| {
    let path = get_enclave_path();

    // 首次：在固定地址分配 mirror buffer 并注册给 libFuzzer
    MIRROR_REGISTERED.get_or_init(|| {
        let actual = read_sancov_cntrs_size(&path);
        if actual == 0 {
            eprintln!("[!] __sancov_cntrs section not found — enclave may not be instrumented");
        }
        // 分配比实际大小稍大的缓冲区
        let sz = actual.max(1).next_power_of_two();
        unsafe {
            let ptr = mmap(
                MIRROR_ADDR as *mut ::libc::c_void,
                sz,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                -1,
                0,
            );
            if ptr == MAP_FAILED {
                panic!(
                    "mmap at {:#x} failed: {}",
                    MIRROR_ADDR,
                    std::io::Error::last_os_error()
                );
            }
            __sanitizer_cov_8bit_counters_init(
                MIRROR_ADDR as *mut u8,
                (MIRROR_ADDR + sz) as *mut u8,
            );
        }
        eprintln!(
            "[+] sancov mirror: {} bytes at {:#x} (actual: {})",
            sz, MIRROR_ADDR, actual
        );
    });

    // 每轮：创建新 enclave（干净状态）→ fuzz → 销毁
    // 销毁时 .fini_array 中的 sancov_dump_to_mirror 自动将计数器 OR 写入
    // MIRROR_ADDR
    let enclave = create_enclave(&path);
    raw_ecall(enclave.geteid(), data);
    // enclave 在此处 drop，sgx_destroy_enclave → .fini_array →
    // sancov_dump_to_mirror
});
