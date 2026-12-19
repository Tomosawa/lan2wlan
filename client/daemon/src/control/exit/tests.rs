use super::*;
use crate::control::CriticalControlAuth;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn registration(base_url: String) -> CriticalControlAuth {
    CriticalControlAuth {
        wake_device_credential: true,
        wake_proxy_v1: false,
        accepted_peer_capabilities: Default::default(),
        base_url,
        token: "device-test-fixture".into(),
        self_node_id: "client-test".into(),
        registration_seq: Some(7),
        signal_signing_identity: None,
    }
}

async fn read_head(socket: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while head.len() < 4096 && !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap().to_ascii_lowercase()
}

async fn fake_reply(socket: &mut TcpStream, body: &str) {
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    socket.write_all(response.as_bytes()).await.unwrap();
}

#[tokio::test]
async fn catalog_uses_device_credential_and_preserves_server_path() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_tx, rx) = watch::channel(Some(registration(format!("http://{address}/control"))));
    let (_stop, shutdown) = watch::channel(false);
    let control = ExitControl::new(DeviceControlSession::capture(rx, shutdown).unwrap()).unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let head = read_head(&mut socket).await;
        assert!(head.starts_with("get /control/api/v1/exit-nodes?after=node-b http/1.1"));
        assert!(head.contains("authorization: bearer device-test-fixture\r\n"));
        assert!(head.contains("x-p2wlan-registration-seq: 7\r\n"));
        fake_reply(
            &mut socket,
            r#"{"nodes":[{"device_id":"node-c","name":"Office","requires_password":true,"remaining_seconds":15}]}"#,
        ).await;
    });
    let page = control.catalog(Some("node-b")).await.unwrap();
    assert_eq!(page.nodes.len(), 1);
    assert_eq!(page.nodes[0].device_id, "node-c");
    assert!(page.nodes[0].requires_password);
    assert!(page.nodes[0].expires_at > Instant::now());
    server.await.unwrap();
}

#[tokio::test]
async fn registration_replacement_discards_an_in_flight_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = registration(format!("http://{address}"));
    let (registration_tx, registration_rx) = watch::channel(Some(state.clone()));
    let (_stop, shutdown) = watch::channel(false);
    let control =
        ExitControl::new(DeviceControlSession::capture(registration_rx, shutdown).unwrap())
            .unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_head(&mut socket).await;
        // Identical values also belong to a different watch generation.
        registration_tx.send_replace(None);
        registration_tx.send_replace(Some(state));
        fake_reply(&mut socket, r#"{"nodes":[]}"#).await;
    });
    let error = control.catalog(None).await.unwrap_err();
    assert_eq!(error, ExitControlError::RegistrationChanged);
    server.await.unwrap();
}

#[test]
fn exit_password_transport_rejects_remote_plaintext_and_userinfo() {
    for base in [
        "http://control.example.com",
        "https://password@control.example.com",
        "https://control.example.com?redirect=1",
        "ftp://127.0.0.1",
    ] {
        assert_eq!(secure_base(base), Err(ExitControlError::InsecureControl));
    }
    assert!(secure_base("https://control.example.com").is_ok());
    assert!(secure_base("http://[::1]:18080").is_ok());
}
