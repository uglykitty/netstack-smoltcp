//! Regression tests that reproduce the bugs found in the static analysis.

use std::time::Duration;

use etherparse::{IpNumber, Ipv4Header, UdpHeader};
use futures::SinkExt;
use tokio::time::timeout;

use ws2tcp_netstack::StackBuilder;

fn make_udp_ipv4(
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_hdr = UdpHeader::with_ipv4_checksum(
        src_port,
        dst_port,
        &Ipv4Header::new(
            (UdpHeader::LEN + payload.len()) as u16,
            64,
            IpNumber::UDP,
            src_ip,
            dst_ip,
        )
        .unwrap(),
        payload,
    )
    .unwrap();

    let ip_hdr = Ipv4Header::new(
        (UdpHeader::LEN + payload.len()) as u16,
        64,
        IpNumber::UDP,
        src_ip,
        dst_ip,
    )
    .unwrap();

    let mut buf = Vec::with_capacity(Ipv4Header::MIN_LEN + UdpHeader::LEN + payload.len());
    ip_hdr.write(&mut buf).unwrap();
    udp_hdr.write(&mut buf).unwrap();
    buf.extend_from_slice(payload);
    buf
}

/// before(include) a15e0b72bfc72cb032e67138070da01e325d66f8
/// sink_buf is used in `Stack` to hold a slot for sending any pkt
///
/// the original assumption is that the `poll_ready` -> `start_send` -> `poll_flush`
/// are called sequentially so the slot could be reused and will never get blocked.
///
/// but once the user calls `send_all` on `Stack`, which will not immediate flush the pkt(call `poll_flush`),
/// then `sink_buf` is could be Some(pkt), then it will trigger `Poll::Pending` branch in `Stack::poll_ready`,
/// who did not register the waker correctly, so it will got hanged forever.
#[tokio::test(flavor = "current_thread")]
async fn bug1_poll_ready_waker_registered_via_send_all() {
    let (mut stack, _runner, _udp_socket, _tcp) = StackBuilder::default()
        .enable_udp(true)
        .udp_buffer_size(64)
        .stack_buffer_size(64)
        .build()
        .unwrap();

    let pkt1 = make_udp_ipv4([1, 2, 3, 4], 1111, [5, 6, 7, 8], 9999, b"first");
    let pkt2 = make_udp_ipv4([1, 2, 3, 4], 1111, [5, 6, 7, 8], 9999, b"second");

    let mut stream = futures::stream::iter([Ok(pkt1), Ok(pkt2)]);

    let result = timeout(Duration::from_secs(1), stack.send_all(&mut stream)).await;
    // should be ok after the fix
    assert!(result.is_ok());
}

fn udp_frame(payload: &[u8]) -> Vec<u8> {
    make_udp_ipv4([10, 0, 0, 1], 1234, [10, 0, 0, 2], 53, payload)
}

#[tokio::test]
async fn malformed_udp_keeps_select_branch_live() {
    use futures::StreamExt;
    let (mut stack, _, udp, _) = StackBuilder::default()
        .enable_udp(true)
        .udp_buffer_size(1)
        .build()
        .unwrap();
    let (mut rx, _) = udp.unwrap().split();
    let mut truncated = udp_frame(b"short");
    truncated[24..26].copy_from_slice(&100u16.to_be_bytes());
    stack.send(truncated).await.unwrap();
    // Only consuming the malformed frame can free a slot for the valid one.
    let producer = async {
        stack.send(udp_frame(b"valid")).await.unwrap();
        futures::future::pending::<()>().await;
    };
    tokio::select! {
        Some((data, _, _)) = rx.next() => assert_eq!(data, b"valid"),
        _ = producer => unreachable!(),
        _ = tokio::time::sleep(Duration::from_secs(1)) => panic!("UDP receive stalled"),
    }
    drop(stack);
    assert!(rx.next().await.is_none());
}

#[tokio::test]
async fn ipv4_fragments_never_become_independent_datagrams() {
    use futures::StreamExt;
    let (mut stack, _, udp, _) = StackBuilder::default().enable_udp(true).build().unwrap();
    let (mut rx, _) = udp.unwrap().split();
    // Make the second fragment look like a valid standalone UDP datagram.
    let mut payload = vec![0; 1320];
    payload[1248..].copy_from_slice(&udp_frame(&[42; 64])[20..]);
    let original = udp_frame(&payload);
    for (offset, more, chunk) in [
        (0, true, &original[20..1276]),
        (157, false, &original[1276..]),
    ] {
        let mut header = Ipv4Header::new(
            chunk.len() as u16,
            64,
            IpNumber::UDP,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
        )
        .unwrap();
        header.dont_fragment = false;
        header.more_fragments = more;
        header.fragment_offset = etherparse::IpFragOffset::try_new(offset).unwrap();
        let mut frame = Vec::new();
        header.write(&mut frame).unwrap();
        frame.extend_from_slice(chunk);
        stack.send(frame).await.unwrap();
    }
    stack.send(udp_frame(b"after")).await.unwrap();
    drop(stack);
    assert_eq!(rx.next().await.unwrap().0, payload);
    assert_eq!(rx.next().await.unwrap().0, b"after");
    assert!(rx.next().await.is_none());
}

#[tokio::test]
async fn udp_round_trip_out_of_order_with_duplicate() {
    use futures::StreamExt;
    let (mut stack, _, udp, _) = StackBuilder::default()
        .enable_udp(true)
        .mtu(1500)
        .build()
        .unwrap();
    let (mut rx, mut tx) = udp.unwrap().split();
    let src = "10.0.0.1:1234".parse().unwrap();
    let dst = "10.0.0.2:53".parse().unwrap();
    let mut previous = None;
    for size in [1472, 1473, 65507] {
        let data: Vec<_> = (0..size).map(|i| i as u8).collect();
        tx.send((data.clone(), src, dst)).await.unwrap();
        let mut parts = Vec::new();
        let mut offset = 0;
        let mut id = None;
        loop {
            let frame = timeout(Duration::from_secs(1), stack.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let (h, bytes) = Ipv4Header::from_slice(&frame).unwrap();
            assert_eq!(h.header_checksum, h.calc_header_checksum());
            assert_eq!(h.total_len as usize, frame.len());
            assert!(frame.len() <= 1500);
            assert_eq!(h.fragment_offset.value() as usize * 8, offset);
            assert_eq!(*id.get_or_insert(h.identification), h.identification);
            offset += bytes.len();
            parts.push(frame);
            if !h.more_fragments {
                break;
            }
            assert_eq!(offset % 8, 0);
        }
        assert_eq!(offset, size + 8);
        if size > 1472 {
            assert_ne!(previous, id);
            previous = id;
            stack.send(parts.last().unwrap().clone()).await.unwrap();
        } else {
            assert_eq!(parts.len(), 1);
        }
        for part in parts.into_iter().rev() {
            stack.send(part).await.unwrap();
        }
        assert_eq!(
            timeout(Duration::from_secs(1), rx.next())
                .await
                .unwrap()
                .unwrap(),
            (data, src, dst)
        );
    }
}

#[tokio::test]
async fn ipv6_mtu_boundaries_and_reverse_order() {
    use futures::StreamExt;
    let (mut stack, _, udp, _) = StackBuilder::default()
        .enable_udp(true)
        .mtu(1280)
        .build()
        .unwrap();
    let (mut rx, mut tx) = udp.unwrap().split();
    let src = "[2001:db8::1]:1234".parse().unwrap();
    let dst = "[2001:db8::2]:53".parse().unwrap();
    for len in [1232, 1233, 65527] {
        let payload: Vec<_> = (0..len).map(|i| i as u8).collect();
        tx.send((payload.clone(), src, dst)).await.unwrap();
        let mut frames = Vec::new();
        let mut offset = 0;
        let mut id = None;
        loop {
            let f = timeout(Duration::from_secs(1), stack.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(f.len() <= 1280);
            assert_eq!(u16::from_be_bytes([f[4], f[5]]) as usize, f.len() - 40);
            if len == 1232 {
                assert_eq!(f[6], 17);
                frames.push(f);
                break;
            }
            assert_eq!((f[6], f[40]), (44, 17));
            assert_eq!(id.get_or_insert(f[44..48].to_vec()), &f[44..48]);
            let flags = u16::from_be_bytes([f[42], f[43]]);
            assert_eq!((flags & !1) as usize, offset);
            offset += f.len() - 48;
            frames.push(f);
            if flags & 1 == 0 {
                assert_eq!(offset, len + 8);
                break;
            }
            assert_eq!(offset % 8, 0);
        }
        for f in frames.into_iter().rev() {
            stack.send(f).await.unwrap();
        }
        assert_eq!(
            timeout(Duration::from_secs(1), rx.next())
                .await
                .unwrap()
                .unwrap(),
            (payload, src, dst)
        );
    }
    assert_eq!(stack.fragment_stats().fragmented, 2);
    assert_eq!(stack.fragment_stats().reassembled, 2);
}
