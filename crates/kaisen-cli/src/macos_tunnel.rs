#[cfg(target_os = "macos")]
mod macos {
    use kaisen_ffi::{KaisenConfig, KaisenEngine, ProxyProfile, ProxyProtocol};
    use std::env;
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
            sc_unit: 0,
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

    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        let (fd, ifname) = open_utun()
            .map_err(|e| format!("failed to open macOS utun (did you run with sudo?): {e}"))?;
        println!("Opened {ifname} (fd={fd})");

        run_cmd(
            "/sbin/ifconfig",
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
        for net in ["198.18.0.0/15", "10.7.0.0/24"] {
            if let Err(err) = run_cmd(
                "/sbin/route",
                &["-n", "add", "-net", net, "-interface", &ifname],
            ) {
                eprintln!("warning: failed to add route {net} -> {ifname}: {err}");
            }
        }

        let default_proxy = env::var("KAISEN_PROXY_HOST")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|host| {
                let port: u16 = env::var("KAISEN_PROXY_PORT")
                    .or_else(|_| env::var("KAISEN_PORT"))
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(443);
                let protocol = if matches!(
                    env::var("KAISEN_PROXY_H3").ok().as_deref(),
                    Some("1" | "true" | "yes")
                ) {
                    ProxyProtocol::Http3
                } else {
                    ProxyProtocol::Http2
                };
                ProxyProfile {
                    name: "proxy".to_string(),
                    host,
                    port,
                    protocol,
                    sni: env::var("KAISEN_PROXY_SNI").ok().filter(|s| !s.is_empty()),
                    username: env::var("KAISEN_PROXY_USER").ok().filter(|s| !s.is_empty()),
                    password: env::var("KAISEN_PROXY_PASS").ok().filter(|s| !s.is_empty()),
                    dialer_proxy: None,
                    doh_url: env::var("KAISEN_DOH_URL").ok().filter(|s| !s.is_empty()),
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
            tailscale_auth_key: env::var("TS_AUTH_KEY").ok().filter(|s| !s.is_empty()),
            tailscale_hostname: Some("kaisen-macos".to_string()),
            state_dir: None,
        };

        let engine = KaisenEngine::new(config, None)?;
        engine.start(fd)?;

        println!("KaisenEngine running on {ifname}!");
        println!("  - Fake-IP DNS:  198.18.0.2:53  (try: dig @198.18.0.2 ifconfig.me)");
        println!("  - Localhost:    10.7.0.0/24 -> 127.0.0.1:<port>");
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

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "macos")]
    {
        macos::run()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("kaisen tunnel currently only runs on macOS".into())
    }
}
