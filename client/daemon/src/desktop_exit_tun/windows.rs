use std::collections::{BTreeSet, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr;
use std::time::Duration;

use ipnet::IpNet;
use windows_sys::Win32::Foundation::ERROR_OBJECT_ALREADY_EXISTS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, GetBestRoute2,
    InitializeIpForwardEntry, IP_ADDRESS_PREFIX, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_0, SOCKADDR_INET,
};

use super::{ADDRESS_V6, DNS, MAX_PACKET};

pub(super) struct Network {
    exceptions: Vec<OwnedRoute>,
}

impl Network {
    pub(super) fn prepare(endpoints: &[SocketAddr]) -> io::Result<Self> {
        let mut exceptions = Vec::new();
        let mut seen = HashSet::new();
        for address in endpoints
            .iter()
            .map(SocketAddr::ip)
            .filter(|ip| !ip.is_loopback())
        {
            if !seen.insert(address) {
                continue;
            }
            let mut original = initialized_row();
            let mut source = sockaddr(address);
            // SAFETY: GetBestRoute2 only borrows initialized stack storage for this call.
            let result = unsafe {
                GetBestRoute2(
                    ptr::null(),
                    0,
                    ptr::null(),
                    &sockaddr(address),
                    0,
                    &mut original,
                    &mut source,
                )
            };
            if result != 0 {
                // DNS may return a family absent on this physical network.
                continue;
            }
            let mut row = initialized_row();
            row.InterfaceLuid = original.InterfaceLuid;
            row.InterfaceIndex = original.InterfaceIndex;
            row.NextHop = original.NextHop;
            row.DestinationPrefix = IP_ADDRESS_PREFIX {
                Prefix: sockaddr(address),
                PrefixLength: if address.is_ipv4() { 32 } else { 128 },
            };
            row.Metric = original.Metric;
            match create(&row) {
                Ok(()) => exceptions.push(OwnedRoute(row)),
                Err(err) if err.raw_os_error() == Some(ERROR_OBJECT_ALREADY_EXISTS as i32) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(Self { exceptions })
    }

    pub(super) async fn install(
        &mut self,
        interface: &str,
        routes: &BTreeSet<IpNet>,
    ) -> io::Result<()> {
        let wide: Vec<u16> = interface.encode_utf16().chain([0]).collect();
        // SAFETY: The C union holds integral values, and the alias is NUL-terminated.
        let mut luid = unsafe { std::mem::zeroed::<NET_LUID_LH>() };
        check(unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) })?;
        // The only alias passed here is our own fixed Wintun name.
        let script = format!(
            r#"
            $ErrorActionPreference = 'Stop'
            $name = '{interface}'
            Set-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 -InterfaceMetric 1 -PolicyStore ActiveStore
            Set-NetIPInterface -InterfaceAlias $name -AddressFamily IPv6 -InterfaceMetric 1 -NlMtuBytes {MAX_PACKET} -DadTransmits 0 -RouterDiscovery Disabled -PolicyStore ActiveStore
            if (-not (Get-NetIPAddress -InterfaceAlias $name -IPAddress '{ADDRESS_V6}' -ErrorAction SilentlyContinue)) {{
                New-NetIPAddress -InterfaceAlias $name -IPAddress '{ADDRESS_V6}' -PrefixLength 128 -PolicyStore ActiveStore | Out-Null
            }}
            Set-DnsClientServerAddress -InterfaceAlias $name -ServerAddresses ('{dns4}', '{dns6}')
        "#,
            dns4 = DNS[0],
            dns6 = DNS[1]
        );
        let mut command = tokio::process::Command::new("powershell.exe");
        command.creation_flags(0x08000000);
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            command
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "exit adapter setup: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        for route in routes {
            let mut row = initialized_row();
            row.InterfaceLuid = luid;
            row.DestinationPrefix = IP_ADDRESS_PREFIX {
                Prefix: sockaddr(route.network()),
                PrefixLength: route.prefix_len(),
            };
            row.NextHop = match route {
                IpNet::V4(_) => sockaddr(Ipv4Addr::UNSPECIFIED.into()),
                IpNet::V6(_) => sockaddr(Ipv6Addr::UNSPECIFIED.into()),
            };
            row.Metric = 0;
            // With the adapter closed, Windows removes its active capture routes.
            create(&row)?;
        }
        if let Some(error) = super::capture_error(interface) {
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        self.exceptions.clear();
    }
}

struct OwnedRoute(MIB_IPFORWARD_ROW2);

impl Drop for OwnedRoute {
    fn drop(&mut self) {
        // SAFETY: The row retains the interface, prefix and hop used at insertion.
        let result = unsafe { DeleteIpForwardEntry2(&self.0) };
        if result != 0 {
            tracing::debug!(result, "exit physical route removal did not succeed");
        }
    }
}

fn create(row: &MIB_IPFORWARD_ROW2) -> io::Result<()> {
    // SAFETY: The native API copies this fully initialized input row.
    check(unsafe { CreateIpForwardEntry2(row) })
}

fn check(result: u32) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result as i32))
    }
}

fn initialized_row() -> MIB_IPFORWARD_ROW2 {
    // SAFETY: The type's primitive fields and unions allow zero initialization.
    let mut row = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row
}

fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(address) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_zero: [0; 8],
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(address.octets()),
                    },
                },
            },
        },
        IpAddr::V6(address) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: address.octets(),
                    },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            },
        },
    }
}
