fn main() {
    println!("cargo:rustc-check-cfg=cfg(local_ops_password)");
    println!("cargo:rerun-if-changed=../../../vpn-config/sdk");
    let password = std::path::Path::new("../../../vpn-config/sdk/ops-password.txt");
    if password.try_exists().expect("无法检查本机运维配置") {
        println!("cargo:rustc-cfg=local_ops_password");
    }
    println!("cargo:rerun-if-changed=build.rs");
    // 只让桌面启动器请求管理员权限。主程序的命令行和诊断入口仍按调用者权限运行。
    println!("cargo:rustc-link-arg-bin=sdk-client=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-bin=sdk-client=/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
    );
}
