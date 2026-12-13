use feno_mcp_grafana::{Grafana, tools};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if feno_plugin_sdk::handle_tools_json(tools)? {
        return Ok(());
    }
    feno_plugin_sdk::init_tracing();
    feno_plugin_sdk::serve_tools_events(Grafana::from_env().await?).await
}
