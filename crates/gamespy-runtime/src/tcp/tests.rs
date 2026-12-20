use super::*;

const WAIT: Duration = Duration::from_secs(3);

#[tokio::test]
async fn listener_drop_preserves_pending_io_and_connection_owner_closes_socket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(WAIT, async {
        let (socket, address) = bind();
        let listener = ManagedListener::from_listener(socket).unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
        let mut client = client.unwrap();
        let mut accepted = accepted.unwrap();
        let mut byte = [0];
        let mut read = Box::pin(accepted.read(&mut byte));
        std::future::poll_fn(|cx| {
            use std::future::Future;
            assert!(read.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(listener);
        let replacement = TcpListener::bind(address).unwrap();
        client.write_all(b"a").await.unwrap();
        assert_eq!(read.await.unwrap(), 1);
        assert_eq!(byte, *b"a");
        accepted.write_all(b"b").await.unwrap();
        client.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, *b"b");
        drop(accepted);
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);
        drop(replacement);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn explicit_connection_close_delivers_written_data_and_eof() {
    let (socket, address) = bind();
    let listener = ManagedListener::from_listener(socket).unwrap();
    let (client, accepted) =
        tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
    let mut client = client.unwrap();
    let mut accepted = accepted.unwrap();
    accepted.write_all(b"finished").await.unwrap();
    accepted.close().await.unwrap();
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    client.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"finished");
    drop(listener);
}

fn bind() -> (TcpListener, SocketAddr) {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

#[tokio::test]
async fn cancelled_accept_does_not_block_later_accepts_or_limit_live_connections() {
    tokio::time::timeout(WAIT, async {
        let (socket, address) = bind();
        let listener = ManagedListener::from_listener(socket).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
        let mut connections = Vec::new();
        // Exceed the former GP/browser listener limit without dropping any owner.
        for _ in 0..257 {
            let (client, accepted) =
                tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
            connections.push((client.unwrap(), accepted.unwrap()));
        }
        drop(listener);
        assert_eq!(connections.len(), 257);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn caller_drives_framing_timeouts_and_response_without_spawning() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (socket, address) = bind();
    let listener = ManagedListener::from_listener(socket).unwrap();
    let (client, accepted) =
        tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
    let mut client = client.unwrap();
    let mut accepted = accepted.unwrap();
    accepted
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    assert_eq!(
        accepted.read(&mut [0]).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(accepted.set_read_timeout(Some(Duration::ZERO)).is_err());
    accepted.set_read_timeout(None).unwrap();
    tokio::time::timeout(WAIT, async {
        tokio::join!(async {
            let mut buffered = Vec::new();
            let first = crate::http::read_raw_async(&mut accepted, &mut buffered, 128).await.unwrap();
            assert!(first.ends_with(b"\x00\xff"));
            let second = crate::http::read_raw_async(&mut accepted, &mut buffered, 128).await.unwrap();
            assert_eq!(second, b"GET / HTTP/1.1\r\n\r\n");
            accepted.write_all(b"ok").await.unwrap();
            accepted.close().await.unwrap();
        }, async {
            client.write_all(b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n\x00\xffGET / HTTP/1.1\r\n\r\n").await.unwrap();
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"ok");
        });
    }).await.unwrap();
    drop(listener);
}
