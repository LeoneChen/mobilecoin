// 告诉编译器不生成 main()，由 libFuzzer 提供 main()
#![no_main]

//! MobileCoin 共识 enclave 的 fuzz target
//!
//! 将 libFuzzer 产生的原始字节直接喂给 `mobileenclave_call` ECALL。
//! enclave 内部会尝试将字节反序列化为 EnclaveCall (CBOR 格式) 并分发处理。
//! 无效输入会被 enclave 优雅地拒绝（返回 SGX_ERROR_INVALID_PARAMETER）。
//!
//! 用法:
//!   ENCLAVE_PATH=./target/debug/libconsensus-enclave.signed.so \
//!     ./target/release/fuzz_ecall corpus/ -max_len=4096

use libfuzzer_sys::fuzz_target;
use mc_consensus_enclave_api::{BlockchainConfig, EnclaveCall};
use mc_common::ResponderId;
use mc_sgx_types::*;
use mc_sgx_urts::SgxEnclave;
use mc_transaction_core::{BlockVersion, FeeMap};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::OnceLock;

// 强制链接 mc_sgx_urts crate，确保其中的 OCALL 实现函数不被 linker 优化掉。
// mc_sgx_urts 里定义了 report_panic_message() 和 enclave_log() 两个
// #[no_mangle] extern "C" 函数，它们是 enclave 运行时通过 OCALL 回调的。
// 如果没有这行，linker 可能因为没有 Rust 代码直接调用这些函数而将它们 GC 掉，
// 导致 enclave 执行 OCALL 时找不到符号而 crash。
extern crate mc_sgx_urts;

// 全局 enclave ID，使用 OnceLock 保证只初始化一次（线程安全的懒初始化）。
// 整个 fuzz 会话期间复用同一个 enclave 实例，不像 EnclaveFuzz 那样每轮重建。
static ENCLAVE_ID: OnceLock<sgx_enclave_id_t> = OnceLock::new();

/// 解析 enclave .signed.so 文件路径
/// 优先级: 环境变量 ENCLAVE_PATH > 可执行文件同目录 > 当前目录
fn get_enclave_path() -> PathBuf {
    // 1. 优先使用环境变量指定的路径
    if let Ok(p) = std::env::var("ENCLAVE_PATH") {
        return PathBuf::from(p);
    }
    // 2. 在 fuzz_ecall 二进制同目录下查找（cargo build 输出在 target/debug/）
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(mc_consensus_enclave::ENCLAVE_FILE);
            if p.exists() {
                return p;
            }
        }
    }
    // 3. 兜底：当前工作目录
    PathBuf::from(mc_consensus_enclave::ENCLAVE_FILE)
}

/// 直接调用 edger8r 生成的 mobileenclave_call C 函数。
///
/// 不使用 MobileCoin 的 make_variable_length_ecall() 封装，因为那个封装
/// 会在遇到 fatal SGX 错误时 panic，导致 libFuzzer 误报为 crash。
/// 这里我们静默接受所有返回码，只让真正的进程级 crash (SIGSEGV 等)
/// 被 libFuzzer 捕获并报告。
///
/// outbuf 分配 256KB，足够大以避免 SGX_ERROR_OUT_OF_MEMORY 重试逻辑。
fn raw_ecall(eid: sgx_enclave_id_t, data: &[u8]) {
    let mut outbuf = vec![0u8; 256 * 1024]; // enclave 的序列化响应写入这里
    let mut outbuf_used: usize = 0;         // enclave 实际写入的字节数
    let mut retry_id: u64 = 0;              // 用于 outbuf 不够大时的重试机制
    let mut retval = sgx_status_t::SGX_SUCCESS; // enclave 函数的返回值

    unsafe {
        // mobileenclave_call 由 edger8r 从 enclave.edl 生成，
        // 在 mc-consensus-enclave crate 的 build.rs 中编译链接。
        // 它负责将 data 拷贝进 enclave（[in] 参数），
        // 触发 enclave 内的 ecall_dispatcher() 进行反序列化和分发。
        mc_consensus_enclave::mobileenclave_call(
            eid,              // enclave 实例 ID
            &mut retval,      // [out] enclave 函数返回值
            data.as_ptr(),    // [in]  输入缓冲区（fuzz 数据）
            data.len(),       //       输入长度
            outbuf.as_mut_ptr(), // [out] 输出缓冲区
            outbuf.len(),        //       输出缓冲区大小
            &mut outbuf_used,    // [out] 实际输出字节数
            &mut retry_id,       // [in,out] 重试 ID
        );
    }
    // 不检查返回值——所有 SGX 错误码都静默忽略。
    // 只有进程级信号（SIGSEGV, SIGABRT 等）才被 libFuzzer 视为真正的 crash。
}

/// 创建 enclave 并完成初始化，返回 enclave ID。
/// 整个 fuzz 会话只调用一次。
fn init_enclave() -> sgx_enclave_id_t {
    let path = get_enclave_path();
    eprintln!("[+] Loading enclave from: {}", path.display());

    // SGX enclave 创建所需的参数
    let mut launch_token: sgx_launch_token_t = [0; 1024]; // 启动令牌（legacy，实际不用）
    let mut launch_token_updated: i32 = 0;
    let mut misc_attr = sgx_misc_attribute_t {
        secs_attr: sgx_attributes_t { flags: 0, xfrm: 0 },
        misc_select: 0,
    };

    // 加载 enclave .signed.so 文件，创建 enclave 实例
    let enclave = SgxEnclave::create(
        &path,
        1, // debug=1，允许调试（enclave 编译时也需要是 debug 模式）
        &mut launch_token,
        &mut launch_token_updated,
        &mut misc_attr,
    )
    .expect("Failed to create enclave");

    let eid = enclave.geteid();
    // 阻止 SgxEnclave 的 Drop 析构函数销毁 enclave。
    // 我们需要 enclave 在整个 fuzz 会话期间保持存活。
    std::mem::forget(enclave);

    // 构造 EnclaveInit 调用，这是 enclave 的一次性初始化操作。
    // 参考: consensus/enclave/tests/enclave_api_tests.rs 中的初始化方式。
    let responder_id = ResponderId::from_str("127.0.0.1:3000").unwrap();
    let init_buf = mc_util_serial::serialize(&EnclaveCall::EnclaveInit(
        responder_id.clone(), // peer_self_id: 节点对外的 peer 身份
        responder_id,         // client_self_id: 节点对外的 client 身份
        None,                 // sealed_key: 无历史密钥，enclave 会生成新的
        BlockchainConfig {
            block_version: BlockVersion::MAX,
            fee_map: FeeMap::default(), // 默认手续费配置
            ..Default::default()        // 其余字段用默认值（governors 等）
        },
    ))
    .expect("Failed to serialize EnclaveInit");

    // 通过 ECALL 发送初始化请求
    raw_ecall(eid, &init_buf);
    eprintln!("[+] Enclave initialized (eid={})", eid);
    eid
}

// libFuzzer 的入口宏：
// 每次 libFuzzer 生成一组新的变异数据 data，就调用这个闭包。
// OnceLock::get_or_init 保证 init_enclave() 只在第一次调用时执行。
fuzz_target!(|data: &[u8]| {
    let eid = *ENCLAVE_ID.get_or_init(init_enclave);
    raw_ecall(eid, data);
});
