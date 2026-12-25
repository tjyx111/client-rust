//! VPN wire 0.3 数据报编码。调用方负责校验当前会话和待确认请求。

use aes::Aes256;
use aes::cipher::{Block, BlockDecrypt, BlockEncrypt, KeyInit};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::aead::rand_core::{OsRng, RngCore};
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const HEADER_LEN: usize = 16;
const BLOCK_LEN: usize = 16;
pub(crate) const MAX_CIPHERTEXT: usize = 65_504;
const VERSION: u16 = 3;

pub const DATA: u8 = 1;
pub const AUTH: u8 = 2;
pub const AUTH_OK: u8 = 3;
pub const KEEPALIVE: u8 = 4;
pub const KEEPALIVE_ACK: u8 = 5;
pub const LOGOUT: u8 = 6;

/// 编码一个数据报，按约定清零保留位和包序号。
///
/// # Errors
/// 报文类型、正文或总长度不符合协议。
pub fn seal(key: &[u8; 32], kind: u8, sid: u64, body: &[u8]) -> Result<Vec<u8>, &'static str> {
    if body.len() > MAX_CIPHERTEXT - HEADER_LEN - 1 {
        return Err("vpn-v02-length");
    }
    validate_body(kind, body)?;
    let mut packet = vec![0; HEADER_LEN];
    packet[0..2].copy_from_slice(&VERSION.to_be_bytes());
    packet[2..4].copy_from_slice(&u16::from(kind).to_be_bytes());
    packet[4..12].copy_from_slice(&sid.to_be_bytes());
    packet.extend_from_slice(body);
    let padding = BLOCK_LEN - packet.len() % BLOCK_LEN;
    let padding_byte = u8::try_from(padding).map_err(|_| "vpn-v02-padding")?;
    packet.resize(packet.len() + padding, padding_byte);
    let cipher = Aes256::new(key.into());
    for block in packet.chunks_exact_mut(BLOCK_LEN) {
        let mut value = Block::<Aes256>::clone_from_slice(block);
        cipher.encrypt_block(&mut value);
        block.copy_from_slice(&value);
    }
    Ok(packet)
}

/// 解码一个数据报并检查期望的会话。返回类型及包含头部的已去填充明文。
///
/// # Errors
/// 密文长度、填充、版本、会话、类型或正文不符合协议。
pub fn open(
    key: &[u8; 32],
    sid: u64,
    encrypted: &[u8],
) -> Result<(u8, Zeroizing<Vec<u8>>), &'static str> {
    if !(BLOCK_LEN..=MAX_CIPHERTEXT).contains(&encrypted.len())
        || !encrypted.len().is_multiple_of(BLOCK_LEN)
    {
        return Err("vpn-v02-length");
    }
    let cipher = Aes256::new(key.into());
    let mut packet = Zeroizing::new(encrypted.to_vec());
    for block in packet.chunks_exact_mut(BLOCK_LEN) {
        let mut value = Block::<Aes256>::clone_from_slice(block);
        cipher.decrypt_block(&mut value);
        block.copy_from_slice(&value);
    }
    let padding = usize::from(packet[packet.len() - 1]);
    if !(1..=BLOCK_LEN).contains(&padding) {
        return Err("vpn-v02-padding");
    }
    let size = packet.len() - padding;
    if !packet[size..]
        .iter()
        .all(|&byte| usize::from(byte) == padding)
    {
        return Err("vpn-v02-padding");
    }
    if size < HEADER_LEN {
        return Err("vpn-v02-length");
    }
    packet.truncate(size);
    if packet[0..2] != VERSION.to_be_bytes() {
        return Err("vpn-v02-version");
    }
    if packet[4..12] != sid.to_be_bytes() {
        return Err("vpn-v02-session");
    }
    let kind = u16::from_be_bytes([packet[2], packet[3]]);
    let kind = u8::try_from(kind).map_err(|_| "vpn-v02-type")?;
    validate_body(kind, &packet[HEADER_LEN..])?;
    Ok((kind, packet))
}

fn validate_body(kind: u8, body: &[u8]) -> Result<(), &'static str> {
    let valid = match kind {
        DATA => valid_ip_packet(body),
        AUTH => body.len() > 8 && valid_ticket(&body[8..]),
        AUTH_OK => body.len() == 8,
        KEEPALIVE | LOGOUT => body.is_empty(),
        KEEPALIVE_ACK => matches!(body, [0 | 1]),
        _ => return Err("vpn-v02-type"),
    };
    if valid { Ok(()) } else { Err("vpn-v02-body") }
}

fn valid_ip_packet(body: &[u8]) -> bool {
    let Some(first) = body.first() else {
        return false;
    };
    match first >> 4 {
        4 if body.len() >= 20 => {
            let header_length = usize::from(first & 15) * 4;
            (20..=body.len()).contains(&header_length)
                && usize::from(u16::from_be_bytes([body[2], body[3]])) == body.len()
        }
        6 if body.len() >= 40 => {
            usize::from(u16::from_be_bytes([body[4], body[5]])) + 40 == body.len()
        }
        _ => false,
    }
}

/// 仅检查 AUTH 容量和标准 Base64 格式，票据内部格式由节点校验。
#[must_use]
pub fn valid_ticket(encoded: &[u8]) -> bool {
    if encoded.is_empty() || encoded.len() > MAX_CIPHERTEXT - HEADER_LEN - 9 {
        return false;
    }
    let mut decoded = Zeroizing::new(vec![0; base64::decoded_len_estimate(encoded.len())]);
    // 解码只验证传输格式。AUTH 始终携带控制面原文，票据长度与外层分组无关。
    STANDARD.decode_slice(encoded, &mut decoded).is_ok()
}

pub(crate) fn transient_network_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkDown
            | std::io::ErrorKind::WouldBlock
    )
}

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const REAUTH_TIMEOUT: Duration = Duration::from_mins(1);
const IDLE_KEEPALIVE_DELAY: Duration = Duration::from_secs(30);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const ACTIVE_PROBE_DELAY: Duration = Duration::from_secs(10);
const AUTH_FAST_INTERVAL: Duration = Duration::from_millis(500);

struct Attempt {
    id: u64,
    first: Instant,
    next: Instant,
    reauth: bool,
}

/// 最近一轮补认证的单调时钟观测。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReauthObservation {
    pub started: Instant,
    pub outcome: Option<ReauthOutcome>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReauthOutcome {
    Succeeded(Instant),
    TimedOut(Instant),
}

/// SDK v0.2 控制状态，仅由隧道宿主线程推进。
pub struct ClientControl {
    pub(crate) peer: SocketAddrV4,
    key: Zeroizing<[u8; 32]>,
    sid: u64,
    token: Zeroizing<String>,
    attempt: Option<Attempt>,
    reauth_observation: Option<ReauthObservation>,
    next_keepalive: Instant,
    last_uplink: Instant,
    last_downlink: Instant,
    probe_sent: bool,
    next_probe: Instant,
    admitted: bool,
}

impl ClientControl {
    /// # Errors
    /// 票据格式不符合数据报契约。
    pub fn new(
        peer: SocketAddrV4,
        key: Zeroizing<[u8; 32]>,
        sid: u64,
        token: Zeroizing<String>,
        now: Instant,
    ) -> Result<Self, &'static str> {
        if !valid_ticket(token.as_bytes()) {
            return Err("vpn-v02-token");
        }
        Ok(Self {
            peer,
            key,
            sid,
            token,
            attempt: None,
            reauth_observation: None,
            next_keepalive: now + IDLE_KEEPALIVE_DELAY,
            last_uplink: now,
            last_downlink: now,
            probe_sent: false,
            next_probe: now + ACTIVE_PROBE_DELAY,
            admitted: false,
        })
    }

    #[must_use]
    pub fn admitted(&self) -> bool {
        self.admitted
    }

    #[must_use]
    pub fn request_id(&self) -> Option<u64> {
        self.attempt.as_ref().map(|attempt| attempt.id)
    }

    #[must_use]
    pub fn reauth_observation(&self) -> Option<ReauthObservation> {
        self.reauth_observation
    }

    /// # Errors
    /// 随机源或认证发送失败，或达到认证时限。
    pub fn tick(
        &mut self,
        now: Instant,
        mut send: impl FnMut(&[u8]) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        if !self.admitted && self.attempt.is_none() {
            self.begin(now, false)?;
        }
        if let Some(attempt) = &mut self.attempt {
            let elapsed = now.saturating_duration_since(attempt.first);
            if elapsed
                >= if attempt.reauth {
                    REAUTH_TIMEOUT
                } else {
                    STARTUP_TIMEOUT
                }
            {
                return Err(if attempt.reauth {
                    // 只记录第一次观察到截止的 tick，后续调用保留终态。
                    if let Some(observation) = &mut self.reauth_observation {
                        observation
                            .outcome
                            .get_or_insert(ReauthOutcome::TimedOut(now));
                    }
                    "vpn-v02-reauth-timeout"
                } else {
                    "vpn-v02-auth-timeout"
                });
            }
            if now >= attempt.next {
                let mut body = Zeroizing::new(attempt.id.to_be_bytes().to_vec());
                body.extend_from_slice(self.token.as_bytes());
                send(&seal(&self.key, AUTH, self.sid, &body)?)?;
                let interval = if elapsed < STARTUP_TIMEOUT {
                    AUTH_FAST_INTERVAL
                } else {
                    Duration::from_secs(1)
                };
                attempt.next = (now + interval).min(if elapsed < STARTUP_TIMEOUT {
                    attempt.first + STARTUP_TIMEOUT
                } else {
                    attempt.first + REAUTH_TIMEOUT
                });
            }
        }
        if self.admitted
            && now.saturating_duration_since(self.last_uplink) >= ACTIVE_PROBE_DELAY
            && self.last_uplink > self.last_downlink
            && now >= self.next_probe
            && !self.probe_sent
        {
            send(&seal(&self.key, KEEPALIVE, self.sid, &[])?)?;
            self.probe_sent = true;
            self.next_probe = now + KEEPALIVE_INTERVAL;
        }
        if self.admitted
            && now.saturating_duration_since(self.last_uplink.max(self.last_downlink))
                >= IDLE_KEEPALIVE_DELAY
            && now >= self.next_keepalive
        {
            send(&seal(&self.key, KEEPALIVE, self.sid, &[])?)?;
            self.next_keepalive = now + KEEPALIVE_INTERVAL;
        }
        Ok(())
    }

    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        let attempt = self.attempt.as_ref().map(|attempt| attempt.next);
        match (attempt, self.admitted) {
            (Some(next), true) => Some(next.min(self.next_keepalive)),
            (next, false) => next,
            (None, true) => Some(self.next_keepalive),
        }
    }

    /// # Errors
    /// 随机源不可用。
    pub fn on_control(&mut self, kind: u8, body: &[u8], now: Instant) -> Result<(), &'static str> {
        match kind {
            AUTH_OK
                if self.attempt.as_ref().is_some_and(|attempt| {
                    body == attempt.id.to_be_bytes()
                        && now
                            < attempt.first
                                + if attempt.reauth {
                                    REAUTH_TIMEOUT
                                } else {
                                    STARTUP_TIMEOUT
                                }
                }) =>
            {
                if let Some(observation) = &mut self.reauth_observation {
                    observation.outcome = Some(ReauthOutcome::Succeeded(now));
                }
                self.next_keepalive = now + IDLE_KEEPALIVE_DELAY;
                self.admitted = true;
                self.attempt = None;
                self.last_downlink = now;
                self.probe_sent = false;
            }
            KEEPALIVE_ACK if body == [1] && self.admitted && self.attempt.is_none() => {
                self.begin(now, true)?;
                self.reauth_observation = Some(ReauthObservation {
                    started: now,
                    outcome: None,
                });
            }
            _ => {}
        }
        Ok(())
    }

    fn begin(&mut self, now: Instant, reauth: bool) -> Result<(), &'static str> {
        let mut bytes = [0; 8];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| "vpn-v02-request-id")?;
        self.attempt = Some(Attempt {
            id: u64::from_be_bytes(bytes),
            first: now,
            next: now,
            reauth,
        });
        Ok(())
    }

    pub(crate) fn note_uplink(&mut self, now: Instant) {
        self.last_uplink = now;
        self.next_probe = now + ACTIVE_PROBE_DELAY;
        self.probe_sent = false;
    }

    pub(crate) fn note_downlink(&mut self, now: Instant) {
        self.last_downlink = now;
        self.next_probe = now + ACTIVE_PROBE_DELAY;
        self.probe_sent = false;
    }

    /// # Errors
    /// 下线报文编码失败。
    pub fn logout_frame(&self) -> Result<Vec<u8>, &'static str> {
        seal(&self.key, LOGOUT, self.sid, &[])
    }

    pub(crate) fn encode_data(&self, body: &[u8]) -> Result<Vec<u8>, &'static str> {
        if !self.admitted {
            return Err("vpn-v02-not-admitted");
        }
        seal(&self.key, DATA, self.sid, body)
    }

    /// # Errors
    /// 数据报格式或会话不匹配。
    pub fn decode(&self, encrypted: &[u8]) -> Result<(u8, Zeroizing<Vec<u8>>), &'static str> {
        open(&self.key, self.sid, encrypted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_ticket_checks_only_transport_format_and_auth_capacity() {
        for encoded in ["YQ==", "+/8=", "YWJj", "AAAAAAAAAAAAAAAAAAAAAA=="] {
            assert!(valid_ticket(encoded.as_bytes()));
        }
        // 标准 Base64 按四字节成组，取 AUTH 能容纳的最后一组及下一组。
        let limit = (MAX_CIPHERTEXT - HEADER_LEN - 8 - 1) / 4 * 4;
        let mut body = vec![0; 8];
        body[7] = 1;
        body.resize(8 + limit, b'A');
        let wire = seal(&[7; 32], AUTH, 1, &body).unwrap();
        assert_eq!(wire.len(), MAX_CIPHERTEXT);
        let (kind, plain) = open(&[7; 32], 1, &wire).unwrap();
        assert_eq!(kind, AUTH);
        assert_eq!(&plain[HEADER_LEN..], body);
        body.extend_from_slice(b"AAAA");
        assert!(!valid_ticket(&body[8..]));
        assert_eq!(seal(&[7; 32], AUTH, 1, &body), Err("vpn-v02-length"));
    }

    #[test]
    fn startup_and_reauth_have_separate_ids_and_deadlines() {
        let key = [0; 32];
        let now = Instant::now();
        let mut control = ClientControl::new(
            "127.0.0.1:10000".parse().unwrap(),
            Zeroizing::new(key),
            7,
            Zeroizing::new("YQ==".into()),
            now,
        )
        .unwrap();
        let mut sent = Vec::new();
        let mut capture = |wire: &[u8]| {
            let (kind, plain) = open(&key, 7, wire).unwrap();
            sent.push((kind, plain[16..].to_vec()));
            Ok(())
        };
        control.tick(now, &mut capture).unwrap();
        let first = control.attempt.as_ref().unwrap().id;
        control
            .tick(now + AUTH_FAST_INTERVAL, &mut capture)
            .unwrap();
        control
            .on_control(
                AUTH_OK,
                &(first ^ 1).to_be_bytes(),
                now + AUTH_FAST_INTERVAL,
            )
            .unwrap();
        assert!(!control.admitted());
        control
            .on_control(AUTH_OK, &first.to_be_bytes(), now + AUTH_FAST_INTERVAL)
            .unwrap();
        assert!(control.admitted());
        assert_eq!(control.reauth_observation(), None);

        let reauth = now + STARTUP_TIMEOUT + AUTH_FAST_INTERVAL;
        control.tick(reauth, &mut capture).unwrap();
        control.on_control(KEEPALIVE_ACK, &[1], reauth).unwrap();
        control.tick(reauth, &mut capture).unwrap();
        let second = control.attempt.as_ref().unwrap().id;
        assert_ne!(first, second);
        control
            .on_control(AUTH_OK, &first.to_be_bytes(), reauth)
            .unwrap();
        control
            .on_control(KEEPALIVE_ACK, &[1], reauth + Duration::from_secs(1))
            .unwrap();
        assert_eq!(control.attempt.as_ref().unwrap().first, reauth);
        assert_eq!(
            control.reauth_observation(),
            Some(ReauthObservation {
                started: reauth,
                outcome: None
            })
        );
        control
            .tick(reauth + STARTUP_TIMEOUT, &mut capture)
            .unwrap();
        assert_eq!(
            control.attempt.as_ref().unwrap().next,
            reauth + Duration::from_secs(6)
        );
        let timeout = reauth + REAUTH_TIMEOUT;
        assert_eq!(
            control.tick(timeout, &mut capture),
            Err("vpn-v02-reauth-timeout")
        );
        assert_eq!(
            control.tick(timeout + Duration::from_millis(1), &mut capture),
            Err("vpn-v02-reauth-timeout")
        );
        assert_eq!(
            control.reauth_observation(),
            Some(ReauthObservation {
                started: reauth,
                outcome: Some(ReauthOutcome::TimedOut(timeout))
            })
        );
        assert_eq!(sent[0], sent[1]);
        for (kind, body) in &sent {
            if *kind == AUTH {
                assert_eq!(&body[8..], b"YQ==");
            }
        }
        assert!(sent.iter().filter(|entry| entry.0 == AUTH).count() >= 3);
    }

    #[test]
    fn matching_reauth_ack_stops_auth_retries_and_preserves_keepalive() {
        let key = [0; 32];
        let now = Instant::now();
        let mut control = ClientControl::new(
            "127.0.0.1:10000".parse().unwrap(),
            Zeroizing::new(key),
            7,
            Zeroizing::new("AAAAAAAAAAAAAAAAAAAAAA==".into()),
            now,
        )
        .unwrap();
        control.tick(now, |_| Ok(())).unwrap();
        let initial_id = control.attempt.as_ref().unwrap().id;
        control
            .on_control(AUTH_OK, &initial_id.to_be_bytes(), now)
            .unwrap();

        let notification = now + KEEPALIVE_INTERVAL;
        control.tick(notification, |_| Ok(())).unwrap();
        control
            .on_control(KEEPALIVE_ACK, &[1], notification)
            .unwrap();
        let reauth_id = control.attempt.as_ref().unwrap().id;
        let mut auth_sent = 0;
        control
            .tick(notification, |wire| {
                let (kind, plain) = open(&key, 7, wire).unwrap();
                assert_eq!(kind, AUTH);
                assert_eq!(&plain[16..24], &reauth_id.to_be_bytes());
                auth_sent += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(auth_sent, 1);
        let completed = notification + Duration::from_millis(100);
        control
            .on_control(AUTH_OK, &reauth_id.to_be_bytes(), completed)
            .unwrap();
        assert!(control.admitted());
        assert!(control.attempt.is_none());

        control
            .tick(notification + AUTH_FAST_INTERVAL, |_| {
                panic!("补认证成功后不应在原重发时间发送")
            })
            .unwrap();
        let mut keepalive_sent = 0;
        for elapsed in [KEEPALIVE_INTERVAL, REAUTH_TIMEOUT] {
            control
                .tick(notification + elapsed, |wire| {
                    assert_eq!(open(&key, 7, wire).unwrap().0, KEEPALIVE);
                    keepalive_sent += 1;
                    Ok(())
                })
                .unwrap();
        }
        assert_eq!(keepalive_sent, 1);
        assert_eq!(
            control.reauth_observation(),
            Some(ReauthObservation {
                started: notification,
                outcome: Some(ReauthOutcome::Succeeded(completed))
            })
        );
        let next = notification + REAUTH_TIMEOUT;
        control.on_control(KEEPALIVE_ACK, &[1], next).unwrap();
        assert_eq!(
            control.reauth_observation(),
            Some(ReauthObservation {
                started: next,
                outcome: None
            })
        );
    }

    #[test]
    fn validates_control_bodies_session_and_padding() {
        let key = [0; 32];
        let sid = 0x0102_0304;
        for (kind, body) in [
            (AUTH, &b"12345678AAAAAAAAAAAAAAAAAAAAAA=="[..]),
            (AUTH_OK, &b"12345678"[..]),
            (KEEPALIVE, &[][..]),
            (KEEPALIVE_ACK, &[0][..]),
            (KEEPALIVE_ACK, &[1][..]),
            (LOGOUT, &[][..]),
        ] {
            let wire = seal(&key, kind, sid, body).unwrap();
            let (decoded, plain) = open(&key, sid, &wire).unwrap();
            assert_eq!(decoded, kind);
            assert_eq!(&plain[..4], &[0, 3, 0, kind]);
            assert_eq!(&plain[4..12], &sid.to_be_bytes());
            assert_eq!(&plain[12..16], &[0; 4]);
            assert_eq!(&plain[16..], body);
            assert_eq!(open(&key, sid + 1, &wire).unwrap_err(), "vpn-v02-session");
            assert_eq!(
                open(&key, sid, &wire[..wire.len() - 1]).unwrap_err(),
                "vpn-v02-length"
            );
        }
        let wire = seal(&key, KEEPALIVE, sid, &[]).unwrap();
        assert_eq!(wire.len(), 32);
        assert_eq!(open(&key, sid, &wire[..16]).unwrap_err(), "vpn-v02-padding");
        assert_eq!(seal(&key, KEEPALIVE_ACK, sid, &[2]), Err("vpn-v02-body"));
        assert_eq!(seal(&key, AUTH_OK, sid, &[1]), Err("vpn-v02-body"));
        assert_eq!(seal(&key, AUTH, sid, b"12345678?"), Err("vpn-v02-body"));
    }
}
