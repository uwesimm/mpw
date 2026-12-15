use actix_web::{web as aw_web, App, HttpServer};
use anyhow::{bail, Context, Result};
use clap::Parser;
use log::{debug, info, warn, LevelFilter};
use rpassword::prompt_password;
use simple_logger::SimpleLogger;

use masterpassword_rs::generate_password;
use mpw::{api_generate, index};

#[cfg(feature = "tls")]
use mpw::tls_server_config;

#[derive(Parser)]
#[command(name = "masterpassword")]
#[command(version = env!("CARGO_PKG_VERSION"))]
struct Opt {
    /// template to use: x-extra,l-long,m-medium,s-short,n-name,P-passphrase,p-pin,b-basic
    #[arg(short = 't', long = "template", default_value = "x")]
    template: char,

    /// password counter (increment to rotate the password for a site; minimum 1)
    #[arg(short = 'c', long = "count", default_value = "1")]
    count: u32,

    /// a=Authentication, i=Login, r=Recovery
    #[arg(short = 'k', long = "kind", default_value = "a")]
    usage: char,

    /// optional context
    #[arg(short = 'x', long = "context", default_value = "")]
    context: String,

    #[arg(short = 'u', long = "user", default_value_t = String::new())]
    user: String,

    #[arg(short = 's', long = "site", default_value_t = String::new())]
    site: String,

    /// start HTTP server
    #[arg(long = "serve")]
    serve: bool,

    /// bind address for HTTP server (plaintext is only allowed on loopback addresses)
    #[arg(long = "bind", default_value = "127.0.0.1")]
    bind: String,

    /// port for HTTP server
    #[arg(long = "port", default_value_t = 8080)]
    port: u16,

    /// TLS certificate file (PEM). If provided together with --tls-key, server will use HTTPS.
    #[arg(long = "tls-cert", default_value_t = String::new())]
    tls_cert: String,

    /// TLS private key file (PEM). If provided together with --tls-cert, server will use HTTPS.
    #[arg(long = "tls-key", default_value_t = String::new())]
    tls_key: String,
}

/// True only for "localhost" and literal loopback IP addresses
/// (127.0.0.0/8, ::1). Sub-domains like `evil.localhost` are deliberately
/// not trusted: they resolve via DNS, and an attacker-controlled resolver
/// could map them to a routable address.
fn is_loopback(bind: &str) -> bool {
    bind == "localhost"
        || bind
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn read_line_visible(prompt: &str) -> Result<String> {
    use std::io::Write;
    print!("{prompt}");
    std::io::stdout().flush().context("flushing stdout")?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .context("reading line")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn main() -> Result<()> {
    SimpleLogger::new()
        .with_level(LevelFilter::Info)
        .init()
        .context("logger init failed")?;

    let opt = Opt::parse();

    if opt.serve {
        let bind_addr = format!("{}:{}", opt.bind, opt.port);
        let tls_requested = !opt.tls_cert.is_empty() && !opt.tls_key.is_empty();

        if !tls_requested && !is_loopback(&opt.bind) {
            // The API accepts master passwords; sending them over plaintext
            // HTTP to a routable interface would expose them to the network.
            bail!(
                "refusing to serve plaintext HTTP on non-loopback address '{}'; \
                 bind to 127.0.0.1 or provide --tls-cert and --tls-key \
                 (requires building with '--features tls')",
                opt.bind
            );
        }

        if tls_requested {
            #[cfg(feature = "tls")]
            {
                info!("starting HTTPS server at https://{}", bind_addr);
                let config = tls_server_config(&opt.tls_cert, &opt.tls_key)?;

                let server = HttpServer::new(|| {
                    App::new()
                        .app_data(mpw::json_config())
                        .route("/", aw_web::get().to(index))
                        .route("/api/generate", aw_web::post().to(api_generate))
                })
                .bind_rustls_0_23(bind_addr.as_str(), config)?
                .run();

                actix_web::rt::System::new()
                    .block_on(server)
                    .context("server failed")?;
            }
            #[cfg(not(feature = "tls"))]
            {
                bail!("TLS support not compiled in; rebuild with '--features tls'");
            }
        } else {
            info!("starting HTTP server at http://{}", bind_addr);
            warn!(
                "serving master passwords over plaintext HTTP on loopback; \
                 do not forward or expose this port - use --tls-cert/--tls-key for anything else"
            );
            let server = HttpServer::new(|| {
                App::new()
                    .app_data(mpw::json_config())
                    .route("/", aw_web::get().to(index))
                    .route("/api/generate", aw_web::post().to(api_generate))
            })
            .bind(bind_addr.as_str())?
            .run();

            actix_web::rt::System::new()
                .block_on(server)
                .context("server failed")?;
        }
    } else {
        debug!("template class {:?} {:?}", opt.template, opt.user);

        let user = if opt.user.is_empty() {
            read_line_visible("user: ")?
        } else {
            opt.user
        };

        // Use env var or prompt for master password. It is deliberately not
        // a command-line flag: argv is visible to other processes via `ps`.
        let master_password = zeroize::Zeroizing::new(match std::env::var("MPW_MASTER_PASSWORD") {
            Ok(pw) => pw,
            Err(_) => prompt_password("password: ").context("reading password")?,
        });

        let site_name = if opt.site.is_empty() {
            read_line_visible("site: ")?
        } else {
            opt.site
        };

        let counter = opt.count;

        let pw = generate_password(
            &master_password,
            &user,
            &site_name,
            counter,
            &opt.context,
            opt.usage,
            opt.template,
            None,
        )?;

        println!(
            "password for user {} and site {} is {}",
            user, site_name, pw
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_loopback;

    #[test]
    fn loopback_names_and_ips_are_accepted() {
        assert!(is_loopback("localhost"));
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("127.5.5.5"));
        assert!(is_loopback("::1"));
    }

    #[test]
    fn routable_and_lookalike_binds_are_rejected() {
        assert!(!is_loopback("0.0.0.0"));
        assert!(!is_loopback("10.0.0.5"));
        assert!(!is_loopback("example.com"));
        // Lookalike names resolve via DNS and are not trusted.
        assert!(!is_loopback("evil.localhost"));
    }
}
