use std::{env, net::SocketAddr};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Url, header::HeaderValue};

pub(crate) struct Config {
    pub url: Url,
    pub token: HeaderValue,
    pub org: Option<u64>,
    pub webhook: Option<(SocketAddr, String)>,
    pub cursor_key: Option<String>,
}

impl Config {
    pub fn new(url: &str, token: &str, org: Option<u64>) -> Result<Self> {
        let mut url = Url::parse(url).map_err(|_| anyhow::anyhow!("invalid GRAFANA_URL"))?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "GRAFANA_URL must be an HTTP(S) base URL without credentials, query, or fragment"
        );
        url.path_segments_mut()
            .expect("HTTP(S) URL")
            .pop_if_empty()
            .push("");
        ensure!(!token.trim().is_empty(), "GRAFANA_TOKEN must not be empty");
        let mut token = HeaderValue::from_str(&format!("Bearer {token}"))
            .context("invalid GRAFANA_TOKEN header")?;
        token.set_sensitive(true);
        ensure!(org != Some(0), "GRAFANA_ORG_ID must be positive");
        Ok(Self {
            url,
            token,
            org,
            webhook: None,
            cursor_key: None,
        })
    }

    pub fn from_env() -> Result<Self> {
        let mut config = Self::new(
            &env::var("GRAFANA_URL").context("GRAFANA_URL is required")?,
            &env::var("GRAFANA_TOKEN").context("GRAFANA_TOKEN is required")?,
            optional("GRAFANA_ORG_ID")?
                .map(|org| org.parse())
                .transpose()
                .context("invalid GRAFANA_ORG_ID")?,
        )?;
        match (
            optional("GRAFANA_WEBHOOK_BIND")?,
            optional("GRAFANA_WEBHOOK_SECRET")?,
        ) {
            (Some(bind), Some(secret)) => {
                ensure!(
                    !secret.trim().is_empty(),
                    "GRAFANA_WEBHOOK_SECRET must not be empty"
                );
                config.webhook = Some((
                    bind.parse().context("invalid GRAFANA_WEBHOOK_BIND")?,
                    secret,
                ));
            }
            (None, None) => {}
            _ => bail!("GRAFANA_WEBHOOK_BIND and GRAFANA_WEBHOOK_SECRET must be set together"),
        }
        config.cursor_key = optional("GRAFANA_CURSOR_KEY")?;
        Ok(config)
    }
}

fn optional(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => bail!("{name} must be UTF-8"),
    }
}
