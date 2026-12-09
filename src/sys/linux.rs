use std::{
    ffi::{OsStr, c_int, c_ushort, c_void},
    mem::MaybeUninit,
    os::fd::AsRawFd,
};

use anyhow::{Context, bail};
use nix::errno::Errno;
use socket2::SockAddr;
use tracing::info;

pub fn hello(interface: &OsStr) -> anyhow::Result<()> {
    info!("Hello from Linux!");

    info!("Looking for interface {:?}", interface);
    let interface_idx = match nix::net::if_::if_nametoindex(interface) {
        Ok(idx) => idx,
        Err(Errno::ENODEV) => {
            if let Some(idx) = interface.to_str().and_then(|s| s.parse().ok()) {
                idx
            } else {
                bail!("No interface found named {:?}", interface);
            }
        }
        Err(e) => {
            return Err(e).context(format!("Failed to look up interface {interface:?}"));
        }
    };

    info!("Found interface with index {interface_idx}");

    // let none_proto = socket2::Protocol::from(0);
    // holy heck this casting is insane. WHY is `ETH_P_ALL` an i32??
    let all_proto = nix::libc::htons(nix::libc::ETH_P_ALL as c_ushort);
    let sock = socket2::Socket::new(
        socket2::Domain::from(nix::libc::AF_PACKET),
        socket2::Type::from(nix::libc::SOCK_RAW),
        Some(socket2::Protocol::from(all_proto as c_int)),
    )
    .context("Failed to create packet socket")?;
    nix::sys::socket::setsockopt(
        &sock,
        promisc::PacketAddMembership,
        &nix::libc::packet_mreq {
            mr_ifindex: interface_idx as c_int,
            mr_type: nix::libc::PACKET_MR_PROMISC as c_ushort,
            mr_alen: 0,
            mr_address: [0; _],
        },
    )
    .context("Failed to enable promiscuous mode on the socket")?;

    sock.bind(&packet_socket_bind_addr(all_proto, interface_idx as c_int))
        .context(format!(
            "Failed to bind packet socket to interface index {interface_idx}"
        ))?;

    info!("Waiting for packets!");
    const BUF_LEN: usize = 4 * 1024 * 1024;
    let mut buf = MaybeUninit::<[u8; BUF_LEN]>::uninit();
    loop {
        let mut peer_addr = MaybeUninit::<nix::libc::sockaddr_storage>::uninit();
        let mut peer_addrlen = size_of_val(&peer_addr) as nix::libc::socklen_t;
        // SAFETY: TODO
        let pkt_len = unsafe {
            nix::libc::recvfrom(
                sock.as_raw_fd(),
                buf.as_mut_ptr() as *mut c_void,
                BUF_LEN,
                nix::libc::MSG_TRUNC,
                peer_addr.as_mut_ptr() as *mut nix::libc::sockaddr,
                &raw mut peer_addrlen,
            )
        };
        let pkt_len = Errno::result(pkt_len).context("Failed to recieve packet")? as usize;
        info!(?pkt_len, ?peer_addrlen);
    }
}

pub mod promisc {
    use nix::{libc, setsockopt_impl, sockopt_impl};
    sockopt_impl!(
        PacketAddMembership,
        SetOnly,
        libc::SOL_PACKET,
        libc::PACKET_ADD_MEMBERSHIP,
        libc::packet_mreq
    );
}

fn packet_socket_bind_addr(sll_protocol: c_ushort, sll_ifindex: c_int) -> SockAddr {
    let mut storage = socket2::SockAddrStorage::zeroed();

    {
        // SAFETY: `socket2::SockAddrStorage::view_as<T>()` requires that `T` be one
        // of the sockaddr_* types supported by the plaform, which `sockaddr_ll` is.
        //
        // NECESSITY: There is no method to initialize a `socket2::SockAddrStorage`
        // with a `sockaddr_ll` without the use of `unsafe`.
        let sockaddr_ll_ptr = unsafe { storage.view_as::<nix::libc::sockaddr_ll>() };

        sockaddr_ll_ptr.sll_family = nix::libc::AF_PACKET as u16;
        sockaddr_ll_ptr.sll_protocol = sll_protocol;
        sockaddr_ll_ptr.sll_ifindex = sll_ifindex;
    }

    // SAFETY: `SockAddr::new(storage, len)` requires that, for whichever
    // `sockaddr_*` type `T` was used to initialize `storage`:
    //  1. The `storage.ss_family` field matches `T`.
    //  2. The `len` is correct for `T`.
    // In this case, `T = sockaddr_ll`, and we ensure:
    //  1. `.sll_family` is set to `AF_PACKET` as required for `sockaddr_ll`.
    //  2. `len` is derived directly from the size of the `sockaddr_ll` type.
    //
    // NECESSITY: There is no method to create a `SockAddr` with the correct
    // content to bind a packet socket to an interface without the use of
    // `unsafe.
    unsafe {
        SockAddr::new(
            storage,
            size_of::<nix::libc::sockaddr_ll>() as socket2::socklen_t,
        )
    }
}
