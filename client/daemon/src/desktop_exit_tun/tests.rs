use super::*;

#[test]
fn selects_remote_lan_without_capturing_the_personal_network() {
    let personal = "10.34.2.0/24".parse().unwrap();
    let physical = ["192.168.1.0/24", "10.34.0.0/16", "fd00:42::/64"];
    let routes = capture_routes(
        personal,
        physical.into_iter().map(|net| net.parse().unwrap()),
    )
    .unwrap();
    for (address, expected) in [
        ("192.168.1.55", Some(25)),
        ("10.34.2.66", None),
        ("10.34.3.6", Some(24)),
        ("1.1.1.1", Some(5)),
        ("fd00:42::1234", Some(65)),
        ("2606:4700::1111", Some(1)),
    ] {
        let address: IpAddr = address.parse().unwrap();
        let selected = routes
            .iter()
            .filter(|net| net.contains(&address))
            .map(IpNet::prefix_len)
            .max();
        assert_eq!(selected, expected, "{address}");
    }
}

#[tokio::test]
#[ignore = "requires administrator privileges and temporarily takes over host routing"]
async fn installs_and_releases_native_routes() {
    let probe = |address: &str| {
        p2pnet_netbind::resolve_route(address.parse().unwrap())
            .and_then(|route| route.interface_name)
    };
    let before = DNS.map(probe);
    #[cfg(target_os = "windows")]
    let (underlay, endpoints) = {
        let destination = "192.0.2.123";
        let physical = probe(destination).expect("a Windows runner has an IPv4 uplink");
        (
            (destination, physical),
            vec!["192.0.2.123:443".parse().unwrap()],
        )
    };
    #[cfg(target_os = "macos")]
    let endpoints = [];
    let exit = TunExit::open("10.42.0.0/24", "test-overlay", &endpoints)
        .await
        .unwrap();
    let interface = exit.device.name().to_owned();
    let through_exit = DNS.map(probe);
    #[cfg(target_os = "windows")]
    let exception = probe(underlay.0);
    drop(exit);
    let after = DNS.map(probe);
    for selected in through_exit {
        assert!(selected.is_some_and(|selected| selected.eq_ignore_ascii_case(&interface)));
    }
    assert_eq!(after, before);
    #[cfg(target_os = "windows")]
    assert_eq!(exception.as_deref(), Some(underlay.1.as_str()));
}
