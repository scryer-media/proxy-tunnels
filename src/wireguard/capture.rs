//! A diagnostic tap on the tunnel's inner packets.
//!
//! When a provider is given a path ([`super::WireGuardTunnelProvider::with_packet_capture`])
//! every decrypted packet that reaches the stack and every packet the stack
//! composes is noted in a pcap file there, so a question such as "did that
//! connection request arrive at all" has an answer that does not depend on
//! what the sockets above counted.
//!
//! Only headers are kept: the IP header, then a TCP header with its options,
//! or a UDP header and the [`UDP_PAYLOAD_HEAD`] bytes after it. No TCP payload
//! is written, so nothing an HTTP request carries can reach the file. The
//! addresses of both ends of every flow do.
//!
//! The tap never slows the tunnel. A packet's headers are copied into a
//! bounded queue and a thread of its own writes them; when that thread falls
//! behind, records are dropped, not waited for.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How many bytes after a UDP header are kept: the length of a uTP header,
/// which is what tells a connection request from data.
pub(crate) const UDP_PAYLOAD_HEAD: usize = 20;

/// The longest record: an IPv6 header and a TCP header with every option.
const SNAP_LENGTH: usize = 40 + 60;

/// Records that may wait for the writer before new ones are dropped.
const QUEUE_DEPTH: usize = 4096;

/// pcap's link type for packets that start at the IP header.
const LINKTYPE_RAW: u32 = 101;

struct Record {
    at: Duration,
    /// The packet's length on the link.
    length: u32,
    kept: u8,
    head: [u8; SNAP_LENGTH],
}

/// The sending half of a capture. Dropping it ends the writer once it has
/// written what is queued.
pub(crate) struct Capture {
    records: SyncSender<Record>,
    #[cfg(test)]
    writer: std::thread::JoinHandle<()>,
}

impl Capture {
    /// Start a capture into `path`, replacing any file there: a new file that
    /// only the owner may read takes the name, and a link there is replaced,
    /// not followed. The file is opened on the writer's thread; a path that cannot be written is logged
    /// and the tunnel runs without a capture. `tunnel` is for log lines only.
    pub(crate) fn start(path: PathBuf, tunnel: &str) -> Option<Self> {
        let (records, queue) = sync_channel(QUEUE_DEPTH);
        let tunnel = tunnel.to_string();
        let spawned = std::thread::Builder::new()
            .name("wg-capture".to_string())
            .spawn(move || match open(&path) {
                Ok(file) => {
                    tracing::warn!(
                        proxy_config_id = tunnel.as_str(),
                        path = %path.display(),
                        "capturing the headers of every packet inside the tunnel"
                    );
                    if let Err(error) = write_all(BufWriter::new(file), &queue) {
                        tracing::warn!(
                            proxy_config_id = tunnel.as_str(),
                            error = %error,
                            "the tunnel's packet capture stopped"
                        );
                    }
                }
                Err(error) => tracing::warn!(
                    proxy_config_id = tunnel.as_str(),
                    path = %path.display(),
                    error = %error,
                    "the tunnel's packet capture could not be opened"
                ),
            });
        match spawned {
            Ok(_writer) => Some(Self {
                records,
                #[cfg(test)]
                writer: _writer,
            }),
            Err(error) => {
                tracing::warn!(error = %error, "the tunnel's packet capture could not start");
                None
            }
        }
    }

    /// Note one packet. Never waits: with the queue full, or the writer gone,
    /// the record is dropped.
    pub(crate) fn note(&self, packet: &[u8]) {
        let kept = headers_length(packet);
        let mut head = [0; SNAP_LENGTH];
        head[..kept].copy_from_slice(&packet[..kept]);
        let record = Record {
            at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
            length: u32::try_from(packet.len()).unwrap_or(u32::MAX),
            kept: kept as u8,
            head,
        };
        match self.records.try_send(record) {
            Ok(()) | Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {}
        }
    }

    /// Stop, and return once everything noted is in the file.
    #[cfg(test)]
    pub(crate) fn finish(self) {
        drop(self.records);
        self.writer.join().expect("the capture writer ends cleanly");
    }
}

/// Names tried for a new capture file before giving up: a few more than runs
/// that reused this process id and were killed before the rename leave.
#[cfg(unix)]
const NEW_FILE_ATTEMPTS: u32 = 16;

/// Only the owner may read the file: it names every peer of the tunnel.
///
/// The file is always a new one, renamed over `path`. A file already there
/// keeps its own permissions and readers, so it is never written to.
#[cfg(unix)]
fn open(path: &std::path::Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::sync::atomic::{AtomicU32, Ordering};

    static NEXT: AtomicU32 = AtomicU32::new(0);

    let mut attempts = 0;
    loop {
        attempts += 1;
        let fresh = path.with_file_name(format!(
            ".wg-capture.{}.{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // `create_new` refuses a link as it refuses any other file there.
        match File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&fresh)
        {
            Ok(file) => {
                if let Err(error) = std::fs::rename(&fresh, path) {
                    let _ = std::fs::remove_file(&fresh);
                    return Err(error);
                }
                return Ok(file);
            }
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists && attempts < NEW_FILE_ATTEMPTS => {
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(not(unix))]
fn open(path: &std::path::Path) -> io::Result<File> {
    File::create(path)
}

fn write_all(mut out: impl Write, queue: &Receiver<Record>) -> io::Result<()> {
    write_file_header(&mut out)?;
    out.flush()?;
    // Block for one record, write every other that is already waiting, then
    // flush, so the file is current whenever the tunnel is quiet.
    while let Ok(record) = queue.recv() {
        write_record(&mut out, &record)?;
        while let Ok(record) = queue.try_recv() {
            write_record(&mut out, &record)?;
        }
        out.flush()?;
    }
    Ok(())
}

fn write_file_header(out: &mut impl Write) -> io::Result<()> {
    out.write_all(&0xa1b2_c3d4_u32.to_le_bytes())?;
    out.write_all(&2_u16.to_le_bytes())?;
    out.write_all(&4_u16.to_le_bytes())?;
    out.write_all(&0_u32.to_le_bytes())?;
    out.write_all(&0_u32.to_le_bytes())?;
    out.write_all(&(SNAP_LENGTH as u32).to_le_bytes())?;
    out.write_all(&LINKTYPE_RAW.to_le_bytes())
}

fn write_record(out: &mut impl Write, record: &Record) -> io::Result<()> {
    let kept = usize::from(record.kept);
    // pcap's seconds are 32 bits wide.
    out.write_all(&(record.at.as_secs() as u32).to_le_bytes())?;
    out.write_all(&record.at.subsec_micros().to_le_bytes())?;
    out.write_all(&u32::from(record.kept).to_le_bytes())?;
    out.write_all(&record.length.to_le_bytes())?;
    out.write_all(&record.head[..kept])
}

/// How much of `packet` is headers: the IP header, then a TCP header with its
/// options, or a UDP header and [`UDP_PAYLOAD_HEAD`] bytes. For any other
/// protocol, for an IPv4 fragment after the first, which carries payload where
/// a transport header would be, and for a packet that does not parse, the IP
/// header alone.
pub(crate) fn headers_length(packet: &[u8]) -> usize {
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    /// The fragment offset within the IPv4 flags and offset field.
    const FRAGMENT_OFFSET: u16 = 0x1fff;

    let (ip, protocol, later_fragment) = match packet.first().map(|first| first >> 4) {
        Some(4) if packet.len() >= 20 => (
            usize::from(packet[0] & 0x0f) * 4,
            packet[9],
            u16::from_be_bytes([packet[6], packet[7]]) & FRAGMENT_OFFSET != 0,
        ),
        // An extension header is "any other protocol": its length is not read.
        Some(6) if packet.len() >= 40 => (40, packet[6], false),
        _ => return packet.len().min(20),
    };
    let ip = ip.clamp(20, 60).min(packet.len());
    let transport = match protocol {
        _ if later_fragment => 0,
        TCP => match packet.get(ip + 12) {
            Some(offset) => (usize::from(offset >> 4) * 4).clamp(20, 60),
            None => 0,
        },
        UDP => 8 + UDP_PAYLOAD_HEAD,
        _ => 0,
    };
    (ip + transport).min(packet.len()).min(SNAP_LENGTH)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(protocol: u8, rest: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol];
        packet.extend_from_slice(&[0; 2]);
        packet.extend_from_slice(&[10, 6, 0, 2, 10, 6, 0, 1]);
        packet.extend_from_slice(rest);
        packet
    }

    fn ipv6(next: u8, rest: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x60, 0, 0, 0, 0, 0, next, 64];
        packet.extend_from_slice(&[0; 32]);
        packet.extend_from_slice(rest);
        packet
    }

    /// A TCP header of `header` bytes followed by `payload` bytes.
    fn tcp(header: usize, payload: usize) -> Vec<u8> {
        let mut segment = vec![0; header + payload];
        segment[12] = ((header / 4) as u8) << 4;
        segment
    }

    #[test]
    fn a_udp_packet_keeps_its_headers_and_a_utp_header_of_payload() {
        assert_eq!(headers_length(&ipv4(17, &[0; 500])), 20 + 8 + 20);
        assert_eq!(headers_length(&ipv6(17, &[0; 500])), 40 + 8 + 20);
        // A datagram shorter than that is kept whole.
        assert_eq!(headers_length(&ipv4(17, &[0; 12])), 20 + 12);
    }

    #[test]
    fn a_tcp_packet_keeps_its_header_and_options_and_no_payload() {
        assert_eq!(headers_length(&ipv4(6, &tcp(20, 1400))), 20 + 20);
        assert_eq!(headers_length(&ipv4(6, &tcp(32, 1400))), 20 + 32);
        assert_eq!(headers_length(&ipv6(6, &tcp(60, 1400))), 40 + 60);
        // A data offset below a real header's is read as the smallest header,
        // so it cannot reach past one.
        assert_eq!(headers_length(&ipv4(6, &tcp(0, 1400))), 20 + 20);
    }

    #[test]
    fn any_other_packet_keeps_its_ip_header_only() {
        assert_eq!(headers_length(&ipv4(1, &[0; 64])), 20);
        assert_eq!(headers_length(&ipv6(58, &[0; 64])), 40);
        assert_eq!(headers_length(&[0x45, 0, 0]), 3);
        assert_eq!(headers_length(&[0xff; 200]), 20);
        assert_eq!(headers_length(&[]), 0);
    }

    #[test]
    fn a_later_ipv4_fragment_keeps_its_ip_header_only() {
        for protocol in [6, 17] {
            let mut later = ipv4(protocol, &[0xff; 500]);
            later[6..8].copy_from_slice(&1_u16.to_be_bytes());
            assert_eq!(headers_length(&later), 20);
            // The same with "more fragments" set.
            later[6..8].copy_from_slice(&(0x2000_u16 | 185).to_be_bytes());
            assert_eq!(headers_length(&later), 20);
        }

        // The first fragment has the transport header, and so does a packet
        // that only carries "don't fragment".
        for flags in [0x2000_u16, 0x4000] {
            let mut first = ipv4(17, &[0; 500]);
            first[6..8].copy_from_slice(&flags.to_be_bytes());
            assert_eq!(headers_length(&first), 20 + 8 + 20);
            let mut first = ipv4(6, &tcp(32, 1400));
            first[6..8].copy_from_slice(&flags.to_be_bytes());
            assert_eq!(headers_length(&first), 20 + 32);
        }
    }

    /// A directory of its own, so the test sees everything a capture leaves.
    #[cfg(unix)]
    fn own_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "proxy-tunnels-capture-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).expect("a new directory");
        directory
    }

    #[cfg(unix)]
    fn names_in(directory: &std::path::Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(directory)
            .expect("the directory is readable")
            .map(|entry| {
                let name = entry.expect("an entry").file_name();
                name.to_string_lossy().into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// A file others may read, and may already have open, is not written to:
    /// the capture takes its name with a new file.
    #[cfg(unix)]
    #[test]
    fn a_capture_replaces_a_readable_file_with_a_private_one() {
        use std::io::Read as _;
        use std::os::unix::fs::PermissionsExt as _;

        let directory = own_directory("replaces");
        let path = directory.join("tunnel.pcap");
        std::fs::write(&path, b"old").expect("the old file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("readable by others");
        let mut reader = File::open(&path).expect("a reader of the old file");

        let capture = Capture::start(path.clone(), "test").expect("the writer starts");
        capture.note(&ipv4(17, &[0; 8]));
        capture.finish();

        let mut seen = Vec::new();
        reader.read_to_end(&mut seen).expect("the old file");
        assert_eq!(seen, b"old");
        let mode = std::fs::metadata(&path)
            .expect("the capture is on disk")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let file = std::fs::read(&path).expect("the capture is on disk");
        assert_eq!(file[..4], 0xa1b2_c3d4_u32.to_le_bytes());
        assert_eq!(names_in(&directory), ["tunnel.pcap"]);
        std::fs::remove_dir_all(&directory).expect("the directory is removed");
    }

    #[cfg(unix)]
    #[test]
    fn a_capture_replaces_a_link_and_leaves_its_target_alone() {
        let directory = own_directory("link");
        let path = directory.join("tunnel.pcap");
        let target = directory.join("target");
        std::fs::write(&target, b"untouched").expect("the link's target");
        std::os::unix::fs::symlink(&target, &path).expect("the link");

        let capture = Capture::start(path.clone(), "test").expect("the writer starts");
        capture.finish();

        assert_eq!(std::fs::read(&target).expect("the target"), b"untouched");
        assert!(
            std::fs::symlink_metadata(&path)
                .expect("the capture is on disk")
                .is_file()
        );
        assert_eq!(names_in(&directory), ["target", "tunnel.pcap"]);
        std::fs::remove_dir_all(&directory).expect("the directory is removed");
    }

    #[test]
    fn a_capture_writes_a_pcap_file_of_truncated_packets() {
        let path = std::env::temp_dir().join(format!(
            "proxy-tunnels-capture-{}-writes.pcap",
            std::process::id()
        ));
        let capture = Capture::start(path.clone(), "test").expect("the writer starts");
        let mut datagram = ipv4(17, &[0; 8]);
        datagram.extend_from_slice(&[0x41; 20]);
        datagram.extend_from_slice(b"payload that must not reach the file");
        capture.note(&datagram);
        capture.note(&ipv4(6, &tcp(20, 900)));
        capture.finish();

        let file = std::fs::read(&path).expect("the capture is on disk");
        std::fs::remove_file(&path).expect("the capture is removed");

        let word = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().expect("four bytes"));
        assert_eq!(word(0), 0xa1b2_c3d4);
        assert_eq!(word(16), SNAP_LENGTH as u32);
        assert_eq!(word(20), LINKTYPE_RAW);

        // First record: 48 bytes kept of the datagram.
        assert_eq!(word(24 + 8), 48);
        assert_eq!(word(24 + 12), datagram.len() as u32);
        assert_eq!(&file[40..40 + 48], &datagram[..48]);
        // Second record: the two headers of a 940-byte segment.
        let second = 40 + 48;
        assert_eq!(word(second + 8), 40);
        assert_eq!(word(second + 12), 940);
        assert_eq!(file.len(), second + 16 + 40);
        assert!(!file.windows(7).any(|window| window == b"payload"));
    }
}
