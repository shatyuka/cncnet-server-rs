//! Console logging.

use crate::config::Settings;

pub fn init(settings: &Settings) {
    let level = settings.log_level.as_filter();
    let filter = format!("warn,cncnet_server={level}");
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}
