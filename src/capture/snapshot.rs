use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::slice;

use anyhow::Result;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_LISTEN, MIB_UDP6ROW_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::model::{Proto, SnapshotEntry};

/// Konversi port dari format Windows IP Helper (network byte order di 16-bit bawah DWORD) ke u16 host.
#[inline]
fn win_port_to_u16(raw_dword: u32) -> u16 {
    u16::from_be(raw_dword as u16)
}

/// Ambil seluruh tabel TCP & UDP (IPv4 + IPv6) beserta PID pemiliknya.
pub fn take_snapshot() -> Result<Vec<SnapshotEntry>> {
    let mut entries = Vec::with_capacity(256);
    collect_tcp_v4(&mut entries)?;
    collect_tcp_v6(&mut entries)?;
    collect_udp_v4(&mut entries)?;
    collect_udp_v6(&mut entries)?;
    Ok(entries)
}

fn collect_tcp_v4(out: &mut Vec<SnapshotEntry>) -> Result<()> {
    let mut size: u32 = 0;
    // Panggil pertama kali untuk mengetahui ukuran buffer yang dibutuhkan.
    let res = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != ERROR_INSUFFICIENT_BUFFER.0 && res != NO_ERROR.0 {
        anyhow::bail!("GetExtendedTcpTable(AF_INET) gagal: {}", res);
    }
    if size == 0 {
        return Ok(());
    }

    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != NO_ERROR.0 {
        anyhow::bail!("GetExtendedTcpTable(AF_INET) data gagal: {}", res);
    }

    // SAFETY: buffer sudah diisi oleh GetExtendedTcpTable dengan ukuran >= sizeof(MIB_TCPTABLE_OWNER_PID).
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { slice::from_raw_parts(table.table.as_ptr(), count) };

    for row in rows {
        let is_listen = row.dwState == MIB_TCP_STATE_LISTEN.0 as u32;
        out.push(SnapshotEntry {
            pid: row.dwOwningPid,
            proto: Proto::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
            local_port: win_port_to_u16(row.dwLocalPort),
            remote_addr: IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes())),
            remote_port: if is_listen {
                0
            } else {
                win_port_to_u16(row.dwRemotePort)
            },
            is_listen,
            tcp_state: Some(row.dwState),
        });
    }
    Ok(())
}

fn collect_tcp_v6(out: &mut Vec<SnapshotEntry>) -> Result<()> {
    let mut size: u32 = 0;
    let res = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != ERROR_INSUFFICIENT_BUFFER.0 && res != NO_ERROR.0 {
        anyhow::bail!("GetExtendedTcpTable(AF_INET6) gagal: {}", res);
    }
    if size == 0 {
        return Ok(());
    }

    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != NO_ERROR.0 {
        anyhow::bail!("GetExtendedTcpTable(AF_INET6) data gagal: {}", res);
    }

    let table = unsafe { &*(buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let rows: &[MIB_TCP6ROW_OWNER_PID] =
        unsafe { slice::from_raw_parts(table.table.as_ptr(), count) };

    for row in rows {
        let is_listen = row.dwState == MIB_TCP_STATE_LISTEN.0 as u32;
        out.push(SnapshotEntry {
            pid: row.dwOwningPid,
            proto: Proto::Tcp,
            local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            local_port: win_port_to_u16(row.dwLocalPort),
            remote_addr: IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
            remote_port: if is_listen {
                0
            } else {
                win_port_to_u16(row.dwRemotePort)
            },
            is_listen,
            tcp_state: Some(row.dwState),
        });
    }
    Ok(())
}

fn collect_udp_v4(out: &mut Vec<SnapshotEntry>) -> Result<()> {
    let mut size: u32 = 0;
    let res = unsafe {
        GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if res != ERROR_INSUFFICIENT_BUFFER.0 && res != NO_ERROR.0 {
        anyhow::bail!("GetExtendedUdpTable(AF_INET) gagal: {}", res);
    }
    if size == 0 {
        return Ok(());
    }

    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if res != NO_ERROR.0 {
        anyhow::bail!("GetExtendedUdpTable(AF_INET) data gagal: {}", res);
    }

    let table = unsafe { &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let rows: &[MIB_UDPROW_OWNER_PID] =
        unsafe { slice::from_raw_parts(table.table.as_ptr(), count) };

    for row in rows {
        out.push(SnapshotEntry {
            pid: row.dwOwningPid,
            proto: Proto::Udp,
            local_addr: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
            local_port: win_port_to_u16(row.dwLocalPort),
            remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            remote_port: 0,
            is_listen: true,
            tcp_state: None,
        });
    }
    Ok(())
}

fn collect_udp_v6(out: &mut Vec<SnapshotEntry>) -> Result<()> {
    let mut size: u32 = 0;
    let res = unsafe {
        GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if res != ERROR_INSUFFICIENT_BUFFER.0 && res != NO_ERROR.0 {
        anyhow::bail!("GetExtendedUdpTable(AF_INET6) gagal: {}", res);
    }
    if size == 0 {
        return Ok(());
    }

    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if res != NO_ERROR.0 {
        anyhow::bail!("GetExtendedUdpTable(AF_INET6) data gagal: {}", res);
    }

    let table = unsafe { &*(buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let rows: &[MIB_UDP6ROW_OWNER_PID] =
        unsafe { slice::from_raw_parts(table.table.as_ptr(), count) };

    for row in rows {
        out.push(SnapshotEntry {
            pid: row.dwOwningPid,
            proto: Proto::Udp,
            local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            local_port: win_port_to_u16(row.dwLocalPort),
            remote_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            remote_port: 0,
            is_listen: true,
            tcp_state: None,
        });
    }
    Ok(())
}
