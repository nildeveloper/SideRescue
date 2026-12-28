use futures::{SinkExt, StreamExt};
use rootcause::prelude::*;

pub enum WsMessage {
    Text(String),
    Close,
}

pub struct AppWebSocket {
    #[cfg(not(feature = "wasm"))]
    inner: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    #[cfg(feature = "wasm")]
    inner: ws_stream_wasm::WsStream,
    #[cfg(feature = "wasm")]
    meta: ws_stream_wasm::WsMeta,
}

impl AppWebSocket {
    pub async fn connect(url: &str, proxy_url: Option<&str>) -> Result<Self, Report> {
        let target_url = if let Some(proxy_url) = proxy_url {
            format!("{}{}", proxy_url, urlencoding::encode(url)).replace("https://", "wss://")
        } else {
            url.to_string()
        };

        #[cfg(not(feature = "wasm"))]
        {
            use tokio::net::TcpStream;
            use tokio::time::{Duration, timeout};
            use tokio_tungstenite::tungstenite::Error;

            let url = reqwest::Url::parse(&target_url).context("Invalid provisioning URL")?;
            let port = url
                .port_or_known_default()
                .ok_or_else(|| report!("Missing provisioning port"))?;
            let host = url
                .host_str()
                .ok_or_else(|| report!("Missing provisioning host"))?;
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let (stream, _) = timeout(Duration::from_secs(30), async {
                let socket = TcpStream::connect((host, port)).await?;
                tokio_tungstenite::client_async_tls(url.as_str(), socket).await
            })
            .await
            .context("Anisette provisioning connection timed out")?
            .map_err(|error| -> Report {
                match error {
                    Error::Http(response) => report!(crate::SideloadError::AnisetteHttp(
                        response.status().as_u16()
                    ))
                    .into(),
                    error => report!(error).into(),
                }
            })
            .context("Failed to connect to the Anisette provisioning service")?;
            Ok(Self { inner: stream })
        }
        #[cfg(feature = "wasm")]
        {
            let (meta, stream) = ws_stream_wasm::WsMeta::connect(&target_url, None)
                .await
                .map_err(|e| report!("WS connect failed: {e:?}"))?;
            Ok(Self {
                meta,
                inner: stream,
            })
        }
    }

    pub async fn send_text(&mut self, text: String) -> Result<(), Report> {
        #[cfg(not(feature = "wasm"))]
        self.inner
            .send(tokio_tungstenite::tungstenite::Message::Text(text.into()))
            .await?;
        #[cfg(feature = "wasm")]
        self.inner
            .send(ws_stream_wasm::WsMessage::Text(text))
            .await
            .map_err(|e| report!("WS send failed: {e:?}"))?;
        Ok(())
    }

    pub async fn next(&mut self) -> Result<WsMessage, Report> {
        #[cfg(not(feature = "wasm"))]
        {
            use tokio::time::{Duration, timeout};
            let message = timeout(Duration::from_secs(30), self.inner.next())
                .await
                .context("Timed out waiting for Anisette provisioning message")?
                .ok_or_else(|| report!("Anisette provisioning socket ended"))??;
            Ok(match message {
                tokio_tungstenite::tungstenite::Message::Text(t) => WsMessage::Text(t.to_string()),
                _ => WsMessage::Close,
            })
        }
        #[cfg(feature = "wasm")]
        {
            let msg = self
                .inner
                .next()
                .await
                .ok_or_else(|| report!("Anisette provisioning socket ended"))?;
            Ok(match msg {
                ws_stream_wasm::WsMessage::Text(t) => WsMessage::Text(t),
                ws_stream_wasm::WsMessage::Binary(_) => WsMessage::Close,
            })
        }
    }

    pub async fn close(&mut self) -> Result<(), Report> {
        #[cfg(not(feature = "wasm"))]
        self.inner.close(None).await?;
        #[cfg(feature = "wasm")]
        self.meta
            .close()
            .await
            .map_err(|e| report!("WS close failed: {e:?}"))?;
        Ok(())
    }
}

#[cfg(all(test, not(feature = "wasm")))]
mod tests {
    use super::*;
    use std::{io::ErrorKind, net::Ipv6Addr};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn connects_to_ipv6_with_a_custom_port() {
        let listener = match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await {
            Ok(listener) => listener,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::AddrNotAvailable | ErrorKind::Unsupported
                ) =>
            {
                return;
            }
            Err(error) => panic!("could not start the local WebSocket fixture: {error}"),
        };
        let url = format!(
            "ws://{}/v3/provisioning_session",
            listener.local_addr().unwrap()
        );
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(socket).await.unwrap();
            socket
                .send(tokio_tungstenite::tungstenite::Message::Text(
                    "ready".into(),
                ))
                .await
                .unwrap();
        };
        let client = async {
            let mut socket = AppWebSocket::connect(&url, None).await.unwrap();
            assert!(
                matches!(socket.next().await.unwrap(), WsMessage::Text(text) if text == "ready")
            );
        };
        tokio::join!(server, client);
    }
}
