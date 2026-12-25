//! 联调夹具用独立 mTLS 身份核对管理页及会员撤销。
use reqwest::blocking::Client;
use std::io::Read;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [ca] = args.as_slice() else {
        return Err("expected CA_FILE".into());
    };
    let root = reqwest::Certificate::from_pem(&std::fs::read(ca)?)?;
    let mut pem = Zeroizing::new(Vec::new());
    std::io::stdin().take(16_385).read_to_end(&mut pem)?;
    if pem.len() > 16_384 {
        return Err("admin fixture identity too large".into());
    }
    let client = Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(root)
        .identity(reqwest::Identity::from_pem(&pem)?)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .https_only(true)
        .build()?;
    drop(pem);
    let origin = "https://192.168.56.103:31880";
    let page_url = format!("{origin}/admin");
    let deadline = Instant::now() + Duration::from_secs(35);
    let mut samples = Vec::new();
    let mut seen = String::new();
    loop {
        let page = client.get(&page_url).send()?.error_for_status()?.text()?;
        let row = user_row(&page)?;
        let stamp = row.split("</td>").nth(2).ok_or("missing last seen")?;
        if row.contains("在线") && stamp != seen {
            let status = if samples.is_empty() {
                "空闲"
            } else {
                "加速中"
            };
            if !row.contains(status) {
                return Err("unexpected admin presence".into());
            }
            stamp.clone_into(&mut seen);
            samples.push(Instant::now());
            println!("admin_heartbeat_sample={} status={status}", samples.len());
            if samples.len() == 3 {
                let intervals: Vec<_> = samples
                    .windows(2)
                    .map(|p| (p[1] - p[0]).as_millis())
                    .collect();
                if !intervals.iter().all(|ms| (9500..=10_500).contains(ms)) {
                    return Err(format!("heartbeat intervals {intervals:?}").into());
                }
                println!("admin_heartbeat_intervals_ms={intervals:?}");
                let csrf = row
                    .split_once("name=\"csrf\" value=\"")
                    .and_then(|(_, rest)| rest.split_once('"'))
                    .map(|(value, _)| value)
                    .ok_or("missing CSRF form field")?;
                let response = client
                    .post(format!("{origin}/admin/membership"))
                    .header("Origin", origin)
                    .form(&[
                        ("csrf", csrf),
                        ("username", "sdk-heartbeat"),
                        ("action", "cancel"),
                    ])
                    .send()?;
                if response.status().as_u16() != 303 {
                    return Err(format!("admin cancellation status {}", response.status()).into());
                }
                break;
            }
        }
        if Instant::now() >= deadline {
            return Err("admin heartbeat deadline".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let page = client.get(page_url).send()?.error_for_status()?.text()?;
    if !user_row(&page)?.contains("空闲") {
        return Err("admin still reports active acceleration".into());
    }
    println!("admin_cancel=303 admin_idle=1");
    Ok(())
}

fn user_row(page: &str) -> Result<&str, &'static str> {
    page.split_once("<tr><td>sdk-heartbeat</td>")
        .and_then(|(_, rest)| rest.split_once("</tr>"))
        .map(|(row, _)| row)
        .ok_or("missing fixture account in admin")
}
