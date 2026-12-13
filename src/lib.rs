mod client;
mod config;
mod downsample;
mod events;
mod tools;
mod webhook;

use anyhow::Result;
use client::Client;
use config::Config;
use events::Alerts;
use feno_plugin_sdk::events::CursorCodec;
pub use tools::tools;

pub struct Grafana {
    client: Client,
    alerts: Alerts,
    webhook_task: Option<tokio::task::JoinHandle<()>>,
}

impl Grafana {
    pub async fn from_env() -> Result<Self> {
        let config = Config::from_env()?;
        let mut plugin = Self::from_config(&config)?;
        if let Some((bind, secret)) = config.webhook {
            let listener = tokio::net::TcpListener::bind(bind).await?;
            plugin.webhook_task = Some(webhook::serve(
                listener,
                plugin.alerts.clone(),
                secret,
                config.org,
            ));
        }
        Ok(plugin)
    }

    /// Construct a client without environment configuration or a webhook listener.
    pub fn new(url: &str, token: &str, org: Option<u64>) -> Result<Self> {
        Self::from_config(&Config::new(url, token, org)?)
    }

    fn from_config(config: &Config) -> Result<Self> {
        let mut random = [0; 32];
        getrandom::fill(&mut random)
            .map_err(|_| anyhow::anyhow!("could not generate cursor key"))?;
        let key = config
            .cursor_key
            .as_deref()
            .map_or(random.as_slice(), str::as_bytes);
        let scope = format!("grafana:{}:{:?}", config.url, config.org);
        Ok(Self {
            client: Client::new(config)?,
            alerts: Alerts::new(CursorCodec::new(key)?.scoped(scope), random),
            webhook_task: None,
        })
    }
}

impl Drop for Grafana {
    fn drop(&mut self) {
        if let Some(task) = &self.webhook_task {
            task.abort();
        }
    }
}
