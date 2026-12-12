use std::{
    ffi::{OsStr, c_int, c_ushort, c_void},
    mem::{self, MaybeUninit},
    os::fd::AsRawFd,
};

use anyhow::{Context, bail};
use bytes::BytesMut;
use nix::{errno::Errno, libc};
use num_enum::FromPrimitive;
use socket2::SockAddr;
use tracing::info;

pub async fn hello(interface: &OsStr) -> anyhow::Result<()> {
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

    let none_proto = socket2::Protocol::from(0);
    let sock = socket2::Socket::new(
        socket2::Domain::from(libc::AF_PACKET),
        socket2::Type::from(libc::SOCK_RAW),
        Some(none_proto),
    )
    .context("Failed to create packet socket")?;
    nix::sys::socket::setsockopt(
        &sock,
        promisc::PacketAddMembership,
        &libc::packet_mreq {
            mr_ifindex: interface_idx as c_int,
            mr_type: libc::PACKET_MR_PROMISC as c_ushort,
            mr_alen: 0,
            mr_address: [0; _],
        },
    )
    .context("Failed to enable promiscuous mode on the socket")?;

    // holy heck this casting is insane. WHY is `ETH_P_ALL` an i32??
    let all_proto = libc::htons(libc::ETH_P_ALL as c_ushort);
    sock.bind(&packet_socket_bind_addr(all_proto, interface_idx as c_int))
        .with_context(|| {
            format!("Failed to bind packet socket to interface index {interface_idx}")
        })?;

    sock.set_nonblocking(true)
        .context("While setting nonblocking on packet socket")?;

    // SAFETY: By the invariants of the `Socket` type, `sock.as_raw_fd()` will
    // return a valid, open file descriptor at this point.
    // We are moving an owning fd wrapper (`sock: Socket`) into `AsyncFd`,
    // retaining no references to `sock` or its file descriptor, so it can't
    // be messed with from outside code.
    // `<Socket as AsRawFd>::as_raw_fd` will always return the same single file
    // descriptor that it owns, and that file descriptor will always refer to
    // the same file description.
    // We must futher ensure that when the `AsyncFd` gives us a mutable
    // reference to the inner `Sock`, we do not modify it in a way that would
    // change the file descriptor that it owns, or the file description
    // referred to by that file descriptor. For instance, we must not
    // `mem::swap` it with a different `Socket`.
    //
    // NECESSITY: With RUSTSEC-2026-0386, it was discovered that the safe
    // `AsyncFd::new*` methods are unsound, and they were replaced with the
    // unsafe `Async::register*` methods, with no safe alternative for
    // doing async I/O on an arbitrary `socket2::Socket`, like a raw packet
    // socket.
    let async_fd = unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(sock, tokio::io::Interest::READABLE)
    }
    .context("While creating AsyncFd for packet socket")?;

    info!("Waiting for packets!");
    let mut bytes = BytesMut::with_capacity(4 * 1024 * 1024);
    let mut peer_addr_storage = MaybeUninit::<libc::sockaddr_storage>::uninit();
    loop {
        let mut peer_addrlen = size_of_val(&peer_addr_storage) as libc::socklen_t;
        bytes.clear();
        let buf = bytes.spare_capacity_mut();

        let mut guard = async_fd
            .readable()
            .await
            .context("While waiting on the packet socket")?;

        let Ok(recv_result) = guard.try_io(|inner| {
            Ok(Errno::result(
                // SAFETY: TODO
                unsafe {
                    libc::recvfrom(
                        inner.get_ref().as_raw_fd(),
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        libc::MSG_TRUNC,
                        peer_addr_storage.as_mut_ptr() as *mut libc::sockaddr,
                        &raw mut peer_addrlen,
                    )
                },
            )?)
        }) else {
            // Err(TryIoError::WouldBlock)
            continue;
        };
        let pkt_len = recv_result.context("recvfrom")? as usize;
        let bytes_read = pkt_len.clamp(usize::MIN, buf.len());

        // SAFETY: TODO
        unsafe { bytes.set_len(bytes_read) };

        let peer_addrlen = peer_addrlen as usize;
        info!(?pkt_len, ?peer_addrlen);

        // SAFETY: To create a new raw pointer from another one, we only need
        // to guarantee that the new pointer is within the bounds of the
        // original allocation. The original allocation was a
        // `MaybeUninit<sockaddr_storage>`, which has the same layout as a
        // `sockaddr_storage`, and we are creating a new pointer to a field
        // (`ss_family`) of a `sockaddr_storage`, which is obvously in-bounds.
        let family_ptr = unsafe { &raw const (*(peer_addr_storage.as_mut_ptr())).ss_family };

        assert!(
            peer_addrlen
                >= mem::offset_of!(libc::sockaddr_storage, ss_family)
                    + size_of::<libc::sa_family_t>()
        );
        // SAFETY: We just asserted that the length of the address written
        // into `peer_addr_ptr` by `recvfrom` is long enough to have
        // initialized the `ss_family` field. So we can safely read it.
        let family = unsafe { family_ptr.read() };

        assert_eq!(family as i32, libc::AF_PACKET);

        assert!(peer_addrlen >= size_of::<libc::sockaddr_ll>());

        // SAFETY: If the kernel says the address family is `AF_PACKET`,
        // and that the addrlen is >= `size_of::<sockaddr_ll>()`, then this
        // is a valid initialized `sockaddr_ll`.
        let peer_addr = unsafe { &mut *(peer_addr_storage.as_mut_ptr() as *mut libc::sockaddr_ll) };

        let sll_protocol =
            sll::Protocol::from_primitive(libc::ntohs(peer_addr.sll_protocol) as i32);
        let sll_pkttype = sll::PacketType::from_primitive(peer_addr.sll_pkttype);
        info!(?sll_protocol, ?sll_pkttype, ?peer_addr.sll_hatype, ?peer_addr.sll_halen);
    }
}

mod sll {
    use nix::libc;
    use num_enum::FromPrimitive;

    #[derive(Debug, PartialEq, Eq, FromPrimitive)]
    #[repr(u8)]
    pub enum PacketType {
        Host = libc::PACKET_HOST,
        Broadcast = libc::PACKET_BROADCAST,
        Multicast = libc::PACKET_MULTICAST,
        OtherHost = libc::PACKET_OTHERHOST,
        Outgoing = libc::PACKET_OUTGOING,
        #[num_enum(catch_all)]
        Unknown(u8),
    }

    // These were taken from https://github.com/torvalds/linux/blob/c7e6e95444f8ce006354c276220cbcf1948d086a/include/uapi/linux/if_ether.h
    #[allow(non_camel_case_types)]
    #[derive(Debug, PartialEq, Eq, FromPrimitive)]
    #[repr(i32)]
    pub enum Protocol {
        /// Ethernet Loopback packet
        LOOP = libc::ETH_P_LOOP,
        /// Xerox PUP packet
        PUP = libc::ETH_P_PUP,
        /// Xerox PUP Addr Trans packet
        PUPAT = libc::ETH_P_PUPAT,
        // /// TSN (IEEE 1722) packet
        // TSN = libc::ETH_P_TSN,
        // /// ERSPAN version 2 (type III)
        // ERSPAN2 = libc::ETH_P_ERSPAN2,
        /// Internet Protocol packet
        IP = libc::ETH_P_IP,
        /// CCITT X.25
        X25 = libc::ETH_P_X25,
        /// Address Resolution packet
        ARP = libc::ETH_P_ARP,
        /// G8BPQ AX.25 Ethernet Packet	[ NOT AN OFFICIALLY REGISTERED ID ]
        BPQ = libc::ETH_P_BPQ,
        /// Xerox IEEE802.3 PUP packet
        IEEEPUP = libc::ETH_P_IEEEPUP,
        /// Xerox IEEE802.3 PUP Addr Trans packet
        IEEEPUPAT = libc::ETH_P_IEEEPUPAT,
        /// B.A.T.M.A.N.-Advanced packet [ NOT AN OFFICIALLY REGISTERED ID ]
        BATMAN = libc::ETH_P_BATMAN,
        /// DEC Assigned proto
        DEC = libc::ETH_P_DEC,
        /// DEC DNA Dump/Load
        DNA_DL = libc::ETH_P_DNA_DL,
        /// DEC DNA Remote Console
        DNA_RC = libc::ETH_P_DNA_RC,
        /// DEC DNA Routing
        DNA_RT = libc::ETH_P_DNA_RT,
        /// DEC LAT
        LAT = libc::ETH_P_LAT,
        /// DEC Diagnostics
        DIAG = libc::ETH_P_DIAG,
        /// DEC Customer use
        CUST = libc::ETH_P_CUST,
        /// DEC Systems Comms Arch
        SCA = libc::ETH_P_SCA,
        /// Trans Ether Bridging
        TEB = libc::ETH_P_TEB,
        /// Reverse Addr Res packet
        RARP = libc::ETH_P_RARP,
        /// Appletalk DDP
        ATALK = libc::ETH_P_ATALK,
        /// Appletalk AARP
        AARP = libc::ETH_P_AARP,
        /// 802.1Q VLAN Extended Header
        _8021Q = libc::ETH_P_8021Q,
        // /// ERSPAN type II
        // ERSPAN = libc::ETH_P_ERSPAN,
        /// IPX over DIX
        IPX = libc::ETH_P_IPX,
        /// IPv6 over bluebook
        IPV6 = libc::ETH_P_IPV6,
        /// IEEE Pause frames. See 802.3 31B
        PAUSE = libc::ETH_P_PAUSE,
        /// Slow Protocol. See 802.3ad 43B
        SLOW = libc::ETH_P_SLOW,
        /// Web-cache coordination protocol defined in draft-wilson-wrec-wccp-v2-00.txt
        WCCP = libc::ETH_P_WCCP,
        /// MPLS Unicast traffic
        MPLS_UC = libc::ETH_P_MPLS_UC,
        /// MPLS Multicast traffic
        MPLS_MC = libc::ETH_P_MPLS_MC,
        /// MultiProtocol Over ATM
        ATMMPOA = libc::ETH_P_ATMMPOA,
        /// PPPoE discovery messages
        PPP_DISC = libc::ETH_P_PPP_DISC,
        /// PPPoE session messages
        PPP_SES = libc::ETH_P_PPP_SES,
        /// HPNA, wlan link local tunnel
        LINK_CTL = libc::ETH_P_LINK_CTL,
        // /// 802.1AC LLC > 1500 bytes
        // _8021AC = libc::ETH_P_8021AC,
        /// Frame-based ATM Transport over Ethernet
        ATMFATE = libc::ETH_P_ATMFATE,
        /// Port Access Entity (IEEE 802.1X)
        PAE = libc::ETH_P_PAE,
        // /// PROFINET
        // PROFINET = libc::ETH_P_PROFINET,
        // /// Multiple proprietary protocols
        // REALTEK = libc::ETH_P_REALTEK,
        /// ATA over Ethernet
        AOE = libc::ETH_P_AOE,
        // /// EtherCAT
        // ETHERCAT = libc::ETH_P_ETHERCAT,
        /// 802.1ad Service VLAN
        _8021AD = libc::ETH_P_8021AD,
        /// 802.1 Local Experimental 1.
        _802_EX1 = libc::ETH_P_802_EX1,
        // /// Infineon Technologies Corporate Research ST Used by MaxLinear GSW DSA
        // MXLGSW = libc::ETH_P_MXLGSW,
        // /// 802.11 Preauthentication
        // PREAUTH = libc::ETH_P_PREAUTH,
        /// TIPC
        TIPC = libc::ETH_P_TIPC,
        /// Link Layer Discovery Protocol
        LLDP = libc::ETH_P_LLDP,
        // /// Media Redundancy Protocol
        // MRP = libc::ETH_P_MRP,
        /// 802.1ae MACsec
        MACSEC = libc::ETH_P_MACSEC,
        /// 802.1ah Backbone Service Tag
        _8021AH = libc::ETH_P_8021AH,
        /// 802.1Q MVRP
        MVRP = libc::ETH_P_MVRP,
        /// IEEE 1588 Timesync
        _1588 = libc::ETH_P_1588,
        // /// NCSI protocol
        // NCSI = libc::ETH_P_NCSI,
        /// IEC 62439-3 PRP/HSRv0
        PRP = libc::ETH_P_PRP,
        // /// Connectivity Fault Management
        // CFM = libc::ETH_P_CFM,
        /// Fibre Channel over Ethernet
        FCOE = libc::ETH_P_FCOE,
        // /// Infiniband over Ethernet
        // IBOE = libc::ETH_P_IBOE,
        /// TDLS
        TDLS = libc::ETH_P_TDLS,
        /// FCoE Initialization Protocol
        FIP = libc::ETH_P_FIP,
        /// IEEE 802.21 Media Independent Handover Protocol
        _80221 = libc::ETH_P_80221,
        // /// IEC 62439-3 HSRv1
        // HSR = libc::ETH_P_HSR,
        // /// Network Service Header
        // NSH = libc::ETH_P_NSH,
        /// Ethernet loopback packet, per IEEE 802.3
        LOOPBACK = libc::ETH_P_LOOPBACK,
        /// deprecated QinQ VLAN [ NOT AN OFFICIALLY REGISTERED ID ]
        QINQ1 = libc::ETH_P_QINQ1,
        /// deprecated QinQ VLAN [ NOT AN OFFICIALLY REGISTERED ID ]
        QINQ2 = libc::ETH_P_QINQ2,
        /// deprecated QinQ VLAN [ NOT AN OFFICIALLY REGISTERED ID ]
        QINQ3 = libc::ETH_P_QINQ3,
        // /// Motorcomm YT921x DSA [ NOT AN OFFICIALLY REGISTERED ID ]
        // YT921X = libc::ETH_P_YT921X,
        /// Ethertype DSA [ NOT AN OFFICIALLY REGISTERED ID ]
        EDSA = libc::ETH_P_EDSA,
        // /// Fake VLAN Header for DSA [ NOT AN OFFICIALLY REGISTERED ID ]
        // DSA_8021Q = libc::ETH_P_DSA_8021Q,
        // /// A5PSW Tag Value [ NOT AN OFFICIALLY REGISTERED ID ]
        // DSA_A5PSW = libc::ETH_P_DSA_A5PSW,
        // /// ForCES inter-FE LFB type
        // IFE = libc::ETH_P_IFE,
        /// IBM af_iucv [ NOT AN OFFICIALLY REGISTERED ID ]
        AF_IUCV = libc::ETH_P_AF_IUCV,
        // /// NXP NETC DSA [ NOT AN OFFICIALLY REGISTERED ID ]
        // NXP_NETC = libc::ETH_P_NXP_NETC,
        /// Dummy type for 802.3 frames
        _802_3 = libc::ETH_P_802_3,
        /// Dummy protocol id for AX.25
        AX25 = libc::ETH_P_AX25,
        /// Every packet (be careful!!!)
        ALL = libc::ETH_P_ALL,
        /// 802.2 frames
        _802_2 = libc::ETH_P_802_2,
        /// Internal only
        SNAP = libc::ETH_P_SNAP,
        /// DEC DDCMP: Internal only
        DDCMP = libc::ETH_P_DDCMP,
        /// Dummy type for WAN PPP frames
        WAN_PPP = libc::ETH_P_WAN_PPP,
        /// Dummy type for PPP MP frames
        PPP_MP = libc::ETH_P_PPP_MP,
        /// Localtalk pseudo type
        LOCALTALK = libc::ETH_P_LOCALTALK,
        // /// CAN: Controller Area Network
        // CAN = libc::ETH_P_CAN,
        /// CANFD: CAN flexible data rate
        CANFD = libc::ETH_P_CANFD,
        // /// CANXL: eXtended frame Length
        // CANXL = libc::ETH_P_CANXL,
        /// Dummy type for Atalk over PPP
        PPPTALK = libc::ETH_P_PPPTALK,
        /// 802.2 frames
        TR_802_2 = libc::ETH_P_TR_802_2,
        /// Mobitex (kaz@cafe.net)
        MOBITEX = libc::ETH_P_MOBITEX,
        /// Card specific control frames
        CONTROL = libc::ETH_P_CONTROL,
        /// Linux-IrDA
        IRDA = libc::ETH_P_IRDA,
        /// Acorn Econet
        ECONET = libc::ETH_P_ECONET,
        /// HDLC frames
        HDLC = libc::ETH_P_HDLC,
        /// 1A for ArcNet :-)
        ARCNET = libc::ETH_P_ARCNET,
        /// Distributed Switch Arch.
        DSA = libc::ETH_P_DSA,
        /// Trailer switch tagging
        TRAILER = libc::ETH_P_TRAILER,
        /// Nokia Phonet frames
        PHONET = libc::ETH_P_PHONET,
        /// IEEE802.15.4 frame
        IEEE802154 = libc::ETH_P_IEEE802154,
        /// ST-Ericsson CAIF protocol
        CAIF = libc::ETH_P_CAIF,
        // /// Multiplexed DSA protocol
        // XDSA = libc::ETH_P_XDSA,
        // /// Qualcomm multiplexing and aggregation protocol
        // MAP = libc::ETH_P_MAP,
        // /// Management component transport protocol packets
        // MCTP = libc::ETH_P_MCTP,
        #[num_enum(catch_all)]
        Unknown(i32),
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
        let sockaddr_ll_ptr = unsafe { storage.view_as::<libc::sockaddr_ll>() };

        sockaddr_ll_ptr.sll_family = libc::AF_PACKET as u16;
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
            size_of::<libc::sockaddr_ll>() as socket2::socklen_t,
        )
    }
}
