//! macOS local `utun` runner for exercising the full `KaisenEngine` stack
//! (utun -> smoltcp -> Fake-IP DNS -> Router -> LocalDev / H2Proxy / Direct)
//! without deploying to a physical iOS device.
//!
//! Usage (requires root to open `utun` and configure routes):
//!   sudo -E cargo run -p kaisen-ffi --example macos_tunnel
//!
//! Then in another terminal:
//!   # 1. Test Fake-IP DNS (198.18.0.2)
//!   dig @198.18.0.2 ifconfig.me
//!   dig @198.18.0.2 peer.ts.net
//!
//!   # 2. Test HTTP/2 proxy through smoltcp + Fake-IP
//!   curl --resolve ifconfig.me:80:$(dig +short @198.18.0.2 ifconfig.me) http://ifconfig.me/ip
//!
//!   # 3. Test LocalDevVPN (10.7.0.1:<port> -> 127.0.0.1:<port>)
//!   python3 -m http.server 8080 --bind 127.0.0.1 &
//!   curl http://10.7.0.1:8080/

#[cfg(target_os = "macos")]
mod macos {
    use kaisen_ffi::{KaisenConfig, KaisenEngine, ProxyProfile};
    use std::env;
    use std::fs;
    use std::io;
    use std::mem;
    use std::os::fd::RawFd;
    use std::process::Command;
    use std::thread;
    use std::time::Duration;

    const AF_SYSTEM: libc::c_int = 32;
    const SYSPROTO_CONTROL: libc::c_int = 2;
    const AF_SYS_CONTROL: u16 = 2;
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
    const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;
    const UTUN_OPT_IFNAME: libc::c_int = 2;

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    fn load_dotenv() {
        let Ok(content) = fs::read_to_string(".env") else {
            return;
        };
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim().trim_matches('"').trim_matches('\'');
                if !key.is_empty() && !val.is_empty() && env::var_os(key).is_none() {
                    // SAFETY: called once at startup before spawning worker threads.
                    unsafe { env::set_var(key, val) };
                }
            }
        }
    }

    fn open_utun() -> io::Result<(RawFd, String)> {
        let fd = unsafe { libc::socket(AF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0u8; 96],
        };
        info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);

        if unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info) } < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        let addr = SockaddrCtl {
            sc_len: mem::size_of::<SockaddrCtl>() as u8,
            sc_family: AF_SYSTEM as u8,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: info.ctl_id,
            sc_unit: 0, // Auto-assign next free utun unit
            sc_reserved: [0; 5],
        };

        if unsafe {
            libc::connect(
                fd,
                &addr as *const SockaddrCtl as *const libc::sockaddr,
                mem::size_of::<SockaddrCtl>() as libc::socklen_t,
            )
        } < 0
        {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        let mut ifname = [0u8; 32];
        let mut len = ifname.len() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                ifname.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            )
        } < 0
        {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        let end = ifname.iter().position(|&b| b == 0).unwrap_or(ifname.len());
        let name = String::from_utf8_lossy(&ifname[..end]).into_owned();
        Ok((fd, name))
    }

    fn run_cmd(prog: &str, args: &[&str]) -> io::Result<()> {
        let status = Command::new(prog).args(args).status()?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "command `{prog} {}` exited with {status}",
                args.join(" ")
            )));
        }
        Ok(())
    }

    pub fn main() -> Result<(), Box<dyn std::error::Error>> {
        load_dotenv();

        let (fd, ifname) = open_utun()
            .map_err(|e| format!("failed to open macOS utun (did you run with sudo?): {e}"))?;
        println!("Opened {ifname} (fd={fd})");

        // Configure utun address and scoped test routes (does not hijack your default route!).
        run_cmd(
            "ifconfig",
            &[
                &ifname,
                "inet",
                "198.18.0.1",
                "10.7.0.1",
                "mtu",
                "1500",
                "up",
            ],
        )?;
        let _ = run_cmd(
            "route",
            &["-n", "add", "-net", "198.18.0.0/15", "-interface", &ifname],
        );
        let _ = run_cmd(
            "route",
            &["-n", "add", "-net", "10.7.0.0/24", "-interface", &ifname],
        );

        let default_proxy = env::var("KAISEN_PROXY_HOST")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|host| {
                let port: u16 = env::var("KAISEN_PROXY_PORT")
                    .or_else(|_| env::var("KAISEN_PORT"))
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(443);
                ProxyProfile {
                    name: "h2-proxy".to_string(),
                    host,
                    port,
                    sni: env::var("KAISEN_PROXY_SNI").ok().filter(|s| !s.is_empty()),
                    username: env::var("KAISEN_PROXY_USER").ok().filter(|s| !s.is_empty()),
                    password: env::var("KAISEN_PROXY_PASS").ok().filter(|s| !s.is_empty()),
                    dialer_proxy: None,
                }
            });

        let config = KaisenConfig {
            local_dev_cidr: "10.7.0.0/24".to_string(),
            local_dev_ports: vec![],
            port_forwards: vec![],
            tailnet_proxy: default_proxy.clone(),
            default_proxy,
            proxy_profiles: vec![],
            default_proxy_name: None,
            rules: vec![],
            geoip_db_path: None,
            bypass_domains: vec!["local".to_string()],
            tailscale_auth_key: None,
            tailscale_hostname: None,
            state_dir: None,
        };

        let engine = KaisenEngine::new(config, None)?;
        engine.start(fd)?;

        println!("KaisenEngine running on {ifname}!");
        println!("  - Fake-IP DNS:  198.18.0.2:53  (try: dig @198.18.0.2 ifconfig.me)");
        println!("  - LocalDevVPN:  10.7.0.0/24 -> 127.0.0.1:<port>");
        println!("  - Press Ctrl+C to stop.");

        loop {
            thread::sleep(Duration::from_secs(5));
            let s = engine.stats();
            println!(
                "[stats] tx={}B rx={}B active_tcp={} total_tcp={} dns={}",
                s.bytes_tx, s.bytes_rx, s.active_tcp_sessions, s.total_tcp_sessions, s.dns_queries
            );
        }
    }
}

#[cfg(target_os = "macos")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    macos::main()
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("macos_tunnel example only runs on macOS");
}
