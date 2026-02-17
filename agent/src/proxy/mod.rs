use reqwest::Proxy;

pub fn build_proxy(proxy_type: &str, proxy_url: &str) -> Result<Proxy, Box<dyn std::error::Error>> {
    match proxy_type {
        "http" | "https" => Ok(Proxy::all(proxy_url)?),
        "socks5" => Ok(Proxy::all(proxy_url)?),
        _ => Err(format!("Unsupported proxy type: {}", proxy_type).into()),
    }
}
