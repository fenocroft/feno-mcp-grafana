use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use futures_util::StreamExt;
use reqwest::{Method, RequestBuilder, header::HeaderMap};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::sync::{Mutex, Semaphore};

use crate::config::Config;

const MAX_BODY: usize = 16 * 1024 * 1024;
const CACHE_TTL: Duration = Duration::from_secs(300);

pub(crate) struct Client {
    http: reqwest::Client,
    base: reqwest::Url,
    types: Mutex<HashMap<String, (Instant, String)>>,
    requests: Semaphore,
}

impl Client {
    pub fn new(config: &Config) -> Result<Self> {
        let mut headers = HeaderMap::new();
        headers.insert(reqwest::header::AUTHORIZATION, config.token.clone());
        if let Some(org) = config.org {
            headers.insert("X-Grafana-Org-Id", org.into());
        }
        Ok(Self {
            http: reqwest::Client::builder()
                .default_headers(headers)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(20))
                .build()?,
            base: config.url.clone(),
            types: Mutex::default(),
            requests: Semaphore::new(4),
        })
    }

    fn request(&self, method: Method, path: &[&str]) -> RequestBuilder {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("HTTP(S) URL")
            .pop_if_empty()
            .extend(path);
        self.http.request(method, url)
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &[&str]) -> Result<T> {
        self.send(self.request(Method::GET, path)).await
    }

    pub async fn get_query<T: DeserializeOwned>(
        &self,
        path: &[&str],
        query: &impl Serialize,
    ) -> Result<T> {
        self.send(self.request(Method::GET, path).query(query))
            .await
    }

    pub async fn post<T: DeserializeOwned>(&self, path: &[&str], body: &Value) -> Result<T> {
        self.send(self.request(Method::POST, path).json(body)).await
    }

    pub async fn delete(&self, path: &[&str]) -> Result<()> {
        let _permit = self.requests.acquire().await?;
        self.response(self.request(Method::DELETE, path)).await?;
        Ok(())
    }

    async fn response(&self, request: RequestBuilder) -> Result<reqwest::Response> {
        let response = request
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("Grafana request failed"))?;
        ensure!(
            response.status().is_success(),
            "Grafana returned HTTP {}",
            response.status().as_u16()
        );
        Ok(response)
    }

    async fn send<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T> {
        let _permit = self.requests.acquire().await?;
        let response = self.response(request).await?;
        ensure!(
            response.content_length().unwrap_or_default() <= MAX_BODY as u64,
            "Grafana response exceeds 16 MiB"
        );
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| anyhow::anyhow!("Grafana response could not be read"))?;
            if bytes.len() + chunk.len() > MAX_BODY {
                bail!("Grafana response exceeds 16 MiB");
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid Grafana response JSON or shape"))
    }

    pub async fn datasource_type(&self, uid: &str) -> Result<String> {
        {
            let mut types = self.types.lock().await;
            types.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            if let Some((_, kind)) = types.get(uid) {
                return Ok(kind.clone());
            }
        }
        let data: Value = self.get(&["api", "datasources", "uid", uid]).await?;
        let kind = data["type"]
            .as_str()
            .filter(|kind| kind.len() <= 100)
            .context("Grafana datasource has no valid type")?
            .to_owned();
        self.cache_type(uid, &kind).await;
        Ok(kind)
    }

    pub async fn cache_type(&self, uid: &str, kind: &str) {
        if uid.len() <= 128 && kind.len() <= 100 {
            let mut types = self.types.lock().await;
            if types.len() < 256 || types.contains_key(uid) {
                types.insert(uid.to_owned(), (Instant::now(), kind.to_owned()));
            }
        }
    }
}
