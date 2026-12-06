mod dotenv;
#[cfg(target_os = "macos")]
mod macos_tunnel;
mod probe_proxy;
mod probe_tailscale;
#[cfg(target_os = "windows")]
mod windows_tunnel;

use std::env;

fn print_usage() {
    eprintln!(
        "Kaisen (回線) CLI\n\n\
         Usage:\n\
           kaisen probe-proxy [--h3] [host:port] Test HTTP/2 or HTTP/3 CONNECT proxy from .env\n\
           kaisen validate-proxy [--h3]          Run FFI proxy validation (with H3->H2 fallback) from .env\n\
           kaisen probe-doh <url> [domain]      Test RFC 8484 DoH over HTTP/2\n\
           kaisen probe-tailscale <host:port>   Test native tailscale-rs peer dial from .env\n\
           kaisen tunnel                        Run desktop TUN tunnel (macOS utun / Windows Wintun)\n"
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    dotenv::load_dotenv();

    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("probe-proxy") => {
            let mut use_h3 = false;
            let mut target = None;
            for arg in args {
                if arg == "--h3" || arg == "--quic" {
                    use_h3 = true;
                } else if target.is_none() {
                    target = Some(arg);
                }
            }
            probe_proxy::run(target, use_h3).await
        }
        Some("validate-proxy") => {
            let use_h3 = args.any(|arg| arg == "--h3" || arg == "--quic");
            probe_proxy::run_validate(use_h3).await
        }
        Some("probe-doh") => {
            let url = args
                .next()
                .ok_or("usage: kaisen probe-doh <https://.../dns-query> [domain]")?;
            probe_proxy::run_doh(url, args.next()).await
        }
        Some("probe-tailscale") => probe_tailscale::run(args.next()).await,
        Some("tunnel") => {
            #[cfg(target_os = "windows")]
            {
                windows_tunnel::run()
            }
            #[cfg(target_os = "macos")]
            {
                macos_tunnel::run()
            }
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            {
                Err("kaisen tunnel is supported on macOS and Windows".into())
            }
        }
        Some("-h" | "--help" | "help") | None => {
            print_usage();
            Ok(())
        }
        Some(other) => {
            eprintln!("Unknown subcommand: {other}\n");
            print_usage();
            std::process::exit(2);
        }
    }
}
