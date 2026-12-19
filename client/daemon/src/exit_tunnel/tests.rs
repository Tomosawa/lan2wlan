use super::*;

fn response(incoming: Incoming) -> Vec<u8> {
    match incoming {
        Incoming::Handshake(frame) => frame,
        _ => panic!("expected encrypted handshake response"),
    }
}

#[test]
fn an_exit_grant_uses_separate_wire_keys_and_replay_state() {
    let a = NodeIdentity::generate();
    let b = NodeIdentity::generate();
    let mut gateway = ExitCipher::new(a.clone(), b.public_key(), "grant-one", true);
    let mut client = ExitCipher::new(b.clone(), a.public_key(), "grant-one", false);
    let mut other = ExitCipher::new(a.clone(), b.public_key(), "grant-two", true);
    let initiation = client.initiation().unwrap();
    assert_eq!(client.initiation().unwrap(), initiation);
    let other_reply = response(other.receive(&initiation).unwrap());
    assert!(matches!(
        client.receive(&other_reply),
        Err(ExitTunnelError::InvalidPacket)
    ));
    let reply = response(gateway.receive(&initiation).unwrap());
    assert_eq!(response(gateway.receive(&initiation).unwrap()), reply);
    assert!(matches!(
        client.receive(&reply).unwrap(),
        Incoming::Established
    ));
    assert!(matches!(
        client.receive(&reply).unwrap(),
        Incoming::Established
    ));
    let frame = client
        .encrypt(b"authenticated inner IP frame fixture")
        .unwrap();
    assert!(matches!(
        gateway.receive(&frame).unwrap(),
        Incoming::Packet(data) if data == b"authenticated inner IP frame fixture"
    ));
    assert!(matches!(
        gateway.receive(&frame),
        Err(ExitTunnelError::InvalidPacket)
    ));
    assert!(matches!(
        other.receive(&frame),
        Err(ExitTunnelError::InvalidPacket)
    ));
}

#[test]
fn an_authenticated_but_unassigned_peer_cannot_install_exit_keys() {
    let a = NodeIdentity::generate();
    let b = NodeIdentity::generate();
    let c = NodeIdentity::generate();
    let mut gateway = ExitCipher::new(a.clone(), b.public_key(), "grant", true);
    let mut unassigned = ExitCipher::new(c, a.public_key(), "grant", false);
    assert!(matches!(
        gateway.receive(&unassigned.initiation().unwrap()),
        Err(ExitTunnelError::InvalidPacket)
    ));
    assert!(!gateway.ready());
    let mut client = ExitCipher::new(b, a.public_key(), "grant", false);
    let reply = response(gateway.receive(&client.initiation().unwrap()).unwrap());
    assert!(matches!(
        client.receive(&reply).unwrap(),
        Incoming::Established
    ));
    assert!(gateway.ready());
}
