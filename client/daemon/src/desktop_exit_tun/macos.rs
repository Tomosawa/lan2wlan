use std::ffi::c_void;
use std::io;
use std::net::SocketAddr;
use std::ptr;
use std::time::Duration;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, CFTypeRef, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use ipnet::IpNet;

use super::{ADDRESS_V6, DNS};

pub(super) struct Network {
    dns: Option<DynamicDns>,
}

impl Network {
    pub(super) fn prepare(_endpoints: &[SocketAddr]) -> io::Result<Self> {
        // Control and Relay sockets are bound to the physical interface.
        Ok(Self { dns: None })
    }

    pub(super) async fn install(
        &mut self,
        interface: &str,
        routes: &std::collections::BTreeSet<IpNet>,
    ) -> io::Result<()> {
        run(
            "/sbin/ifconfig",
            &[
                interface,
                "inet6",
                &ADDRESS_V6.to_string(),
                "prefixlen",
                "128",
                "alias",
            ],
        )
        .await?;
        // The kernel removes routes attached to the utun when its fd closes.
        for route in routes {
            let family = if route.addr().is_ipv4() {
                "-inet"
            } else {
                "-inet6"
            };
            run(
                "/sbin/route",
                &[
                    "-n",
                    "add",
                    family,
                    "-net",
                    &route.to_string(),
                    "-interface",
                    interface,
                ],
            )
            .await?;
        }
        // The IPv6 address may briefly remain tentative after ifconfig.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while let Some(error) = super::capture_error(interface) {
            if tokio::time::Instant::now() >= deadline {
                return Err(error);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        self.dns = Some(DynamicDns::install(interface)?);
        Ok(())
    }
}

async fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let output = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::process::Command::new(program)
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

#[link(name = "SystemConfiguration", kind = "framework")]
extern "C" {
    fn SCDynamicStoreCreate(
        allocator: *const c_void,
        name: CFStringRef,
        callback: *const c_void,
        context: *const c_void,
    ) -> CFTypeRef;
    fn SCDynamicStoreAddTemporaryValue(store: CFTypeRef, key: CFStringRef, value: CFTypeRef) -> u8;
}

struct DynamicDns(CFType);

// SAFETY: SCDynamicStore sessions can be released on another thread. The
// session has no callbacks and this owner never exposes its handle.
unsafe impl Send for DynamicDns {}

impl DynamicDns {
    fn install(interface: &str) -> io::Result<Self> {
        let name = CFString::new("lan2wlan Exit DNS");
        // SAFETY: The name outlives the call and null selects a callback-free session.
        let raw = unsafe {
            SCDynamicStoreCreate(
                ptr::null(),
                name.as_concrete_TypeRef(),
                ptr::null(),
                ptr::null(),
            )
        };
        if raw.is_null() {
            return Err(io::Error::other(
                "could not open a macOS DNS configuration session",
            ));
        }
        // SAFETY: The Create function transfers one reference to the caller.
        let session = Self(unsafe { CFType::wrap_under_create_rule(raw) });
        let key = CFString::new(&format!(
            "State:/Network/Service/lan2wlan-exit-{interface}/DNS"
        ));
        let servers = DNS.map(CFString::new);
        let values = CFDictionary::from_CFType_pairs(&[
            (
                CFString::new("ServerAddresses"),
                CFArray::from_CFTypes(&servers).as_CFType(),
            ),
            (
                CFString::new("SupplementalMatchDomains"),
                CFArray::from_CFTypes(&[CFString::new("")]).as_CFType(),
            ),
            (
                CFString::new("SupplementalMatchOrders"),
                CFArray::from_CFTypes(&[CFNumber::from(1_i32)]).as_CFType(),
            ),
            (
                CFString::new("InterfaceName"),
                CFString::new(interface).as_CFType(),
            ),
        ]);
        // SAFETY: The property-list dictionary and key are retained through the call.
        let added = unsafe {
            SCDynamicStoreAddTemporaryValue(
                session.0.as_CFTypeRef(),
                key.as_concrete_TypeRef(),
                values.as_CFTypeRef(),
            )
        };
        if added == 0 {
            return Err(io::Error::other(
                "could not install temporary macOS exit DNS",
            ));
        }
        Ok(session)
    }
}
