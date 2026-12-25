#![windows_subsystem = "windows"]

use std::os::windows::process::CommandExt;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let result = std::env::current_exe().and_then(|path| {
        Command::new(path.with_file_name("simple-vpn-client.exe"))
            .args(["--status-pipe", "--gui"])
            .creation_flags(0x0800_0000)
            .status()
    });
    match result {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        _ => {
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
                    std::ptr::null_mut(),
                    windows_sys::w!(
                        "启动失败。请确认 simple-vpn-client.exe 与本程序位于同一目录。"
                    ),
                    windows_sys::w!("游戏加速"),
                    0,
                );
            }
            ExitCode::FAILURE
        }
    }
}
