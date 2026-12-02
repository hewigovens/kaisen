mod dotenv;
mod macos_tunnel;
mod probe_proxy;
mod probe_tailscale;

use std::env;

fn print_usage() {
    eprintln!(
        "Kaisen (回線) CLI\n\n\
         Usage:\n\
           kaisen probe-proxy [host:port]       Test HTTP/2 CONNECT proxy from .env\n\
           kaisen probe-doh <url> [domain]      Test RFC 8484 DoH over HTTP/2\n\
           kaisen probe-tailscale <host:port>   Test native tailscale-rs peer dial from .env\n\
           kaisen tunnel                        Run macOS utun local tunnel (requires sudo -E)\n"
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
        Some("probe-proxy") => probe_proxy::run(args.next()).await,
        Some("probe-doh") => {
            let url = args
                .next()
                .ok_or("usage: kaisen probe-doh <https://.../dns-query> [domain]")?;
            probe_proxy::run_doh(url, args.next()).await
        }
        Some("probe-tailscale") => probe_tailscale::run(args.next()).await,
        Some("tunnel") => macos_tunnel::run(),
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
