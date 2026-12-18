use anyhow::{anyhow, Result};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex, Notify};

const YAMUX_VERSION: u8 = 0;
const HEADER_LEN: usize = 12;

const TYPE_DATA: u8 = 0;
const TYPE_WINDOW_UPDATE: u8 = 1;
const TYPE_PING: u8 = 2;
const TYPE_GO_AWAY: u8 = 3;

const FLAG_SYN: u16 = 0x0001;
const FLAG_ACK: u16 = 0x0002;
const FLAG_FIN: u16 = 0x0004;
const FLAG_RST: u16 = 0x0008;

pub const INITIAL_STREAM_WINDOW: u32 = 256 * 1024;
const MAX_DATA_CHUNK: usize = 32 * 1024;
const WINDOW_UPDATE_THRESHOLD: u32 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameHeader {
    version: u8,
    msg_type: u8,
    flags: u16,
    stream_id: u32,
    length: u32,
}

impl FrameHeader {
    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0] = self.version;
        buf[1] = self.msg_type;
        buf[2..4].copy_from_slice(&self.flags.to_be_bytes());
        buf[4..8].copy_from_slice(&self.stream_id.to_be_bytes());
        buf[8..12].copy_from_slice(&self.length.to_be_bytes());
        buf
    }

    fn decode(buf: &[u8; HEADER_LEN]) -> Self {
        Self {
            version: buf[0],
            msg_type: buf[1],
            flags: u16::from_be_bytes([buf[2], buf[3]]),
            stream_id: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            length: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
        }
    }
}

enum OutboundFrame {
    Raw {
        header: FrameHeader,
        payload: Vec<u8>,
    },
    Shutdown,
}

struct StreamShared {
    recv_buf: Mutex<VecDeque<u8>>,
    recv_closed: AtomicBool,
    recv_reset: AtomicBool,
    recv_notify: Notify,
    send_window: AtomicU32,
    send_notify: Notify,
    unacked_recv: AtomicU32,
}

impl StreamShared {
    fn new() -> Self {
        Self {
            recv_buf: Mutex::new(VecDeque::new()),
            recv_closed: AtomicBool::new(false),
            recv_reset: AtomicBool::new(false),
            recv_notify: Notify::new(),
            send_window: AtomicU32::new(INITIAL_STREAM_WINDOW),
            send_notify: Notify::new(),
            unacked_recv: AtomicU32::new(0),
        }
    }
}

#[derive(Clone)]
pub struct YamuxSession {
    next_stream_id: Arc<AtomicU32>,
    streams: Arc<Mutex<HashMap<u32, Arc<StreamShared>>>>,
    out_tx: mpsc::Sender<OutboundFrame>,
    closed: Arc<AtomicBool>,
}

impl YamuxSession {
    /// Creates a client-side HashiCorp yamux v0 session over any `AsyncRead + AsyncWrite` transport.
    pub fn new_client<IO>(io: IO) -> Self
    where
        IO: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(io);
        let (out_tx, mut out_rx) = mpsc::channel::<OutboundFrame>(256);
        let streams: Arc<Mutex<HashMap<u32, Arc<StreamShared>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        // Writer task
        let closed_w = closed.clone();
        tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                match frame {
                    OutboundFrame::Raw { header, payload } => {
                        let hdr = header.encode();
                        if writer.write_all(&hdr).await.is_err() {
                            break;
                        }
                        if !payload.is_empty() && writer.write_all(&payload).await.is_err() {
                            break;
                        }
                        if writer.flush().await.is_err() {
                            break;
                        }
                    }
                    OutboundFrame::Shutdown => {
                        let _ = writer.shutdown().await;
                        break;
                    }
                }
            }
            closed_w.store(true, Ordering::Release);
        });

        // Reader task
        let streams_r = streams.clone();
        let out_tx_r = out_tx.clone();
        let closed_r = closed.clone();
        tokio::spawn(async move {
            let mut hdr_buf = [0u8; HEADER_LEN];
            loop {
                if reader.read_exact(&mut hdr_buf).await.is_err() {
                    break;
                }
                let hdr = FrameHeader::decode(&hdr_buf);
                if hdr.version != YAMUX_VERSION {
                    break;
                }
                match hdr.msg_type {
                    TYPE_DATA => {
                        let mut data = vec![0u8; hdr.length as usize];
                        if !data.is_empty() && reader.read_exact(&mut data).await.is_err() {
                            break;
                        }
                        let st = { streams_r.lock().await.get(&hdr.stream_id).cloned() };
                        if let Some(shared) = st {
                            if !data.is_empty() {
                                let mut buf = shared.recv_buf.lock().await;
                                buf.extend(data);
                            }
                            if hdr.flags & FLAG_FIN != 0 {
                                shared.recv_closed.store(true, Ordering::Release);
                            }
                            if hdr.flags & FLAG_RST != 0 {
                                shared.recv_reset.store(true, Ordering::Release);
                                shared.recv_closed.store(true, Ordering::Release);
                                shared.send_notify.notify_waiters();
                            }
                            shared.recv_notify.notify_waiters();
                        }
                    }
                    TYPE_WINDOW_UPDATE => {
                        let st = { streams_r.lock().await.get(&hdr.stream_id).cloned() };
                        if let Some(shared) = st {
                            if hdr.length > 0 {
                                shared.send_window.fetch_add(hdr.length, Ordering::AcqRel);
                                shared.send_notify.notify_waiters();
                            }
                            if hdr.flags & FLAG_FIN != 0 {
                                shared.recv_closed.store(true, Ordering::Release);
                                shared.recv_notify.notify_waiters();
                            }
                            if hdr.flags & FLAG_RST != 0 {
                                shared.recv_reset.store(true, Ordering::Release);
                                shared.recv_closed.store(true, Ordering::Release);
                                shared.recv_notify.notify_waiters();
                                shared.send_notify.notify_waiters();
                            }
                        }
                    }
                    TYPE_PING => {
                        if hdr.flags & FLAG_SYN != 0 {
                            let _ = out_tx_r
                                .try_send(OutboundFrame::Raw {
                                    header: FrameHeader {
                                        version: YAMUX_VERSION,
                                        msg_type: TYPE_PING,
                                        flags: FLAG_ACK,
                                        stream_id: 0,
                                        length: hdr.length,
                                    },
                                    payload: Vec::new(),
                                });
                        }
                    }
                    TYPE_GO_AWAY => {
                        break;
                    }
                    _ => {
                        break;
                    }
                }
            }

            closed_r.store(true, Ordering::Release);
            let map = streams_r.lock().await;
            for shared in map.values() {
                shared.recv_closed.store(true, Ordering::Release);
                shared.recv_reset.store(true, Ordering::Release);
                shared.recv_notify.notify_waiters();
                shared.send_notify.notify_waiters();
            }
        });

        Self {
            next_stream_id: Arc::new(AtomicU32::new(1)),
            streams,
            out_tx,
            closed,
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Opens a new client-initiated stream (odd stream ID) and sends SYN immediately.
    pub async fn open_stream(&self) -> Result<YamuxStream> {
        if self.is_closed() {
            return Err(anyhow!("yamux session is closed"));
        }
        let stream_id = self.next_stream_id.fetch_add(2, Ordering::AcqRel);
        let shared = Arc::new(StreamShared::new());
        {
            self.streams.lock().await.insert(stream_id, shared.clone());
        }

        let syn = OutboundFrame::Raw {
            header: FrameHeader {
                version: YAMUX_VERSION,
                msg_type: TYPE_WINDOW_UPDATE,
                flags: FLAG_SYN,
                stream_id,
                length: 0,
            },
            payload: Vec::new(),
        };
        if self.out_tx.send(syn).await.is_err() {
            self.streams.lock().await.remove(&stream_id);
            return Err(anyhow!("failed sending yamux SYN: session closed"));
        }

        Ok(YamuxStream {
            stream_id,
            shared,
            out_tx: self.out_tx.clone(),
            streams: self.streams.clone(),
            session_closed: self.closed.clone(),
            write_closed: false,
            pending_read_future: None,
            pending_write_future: None,
        })
    }

    pub async fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self
            .out_tx
            .send(OutboundFrame::Raw {
                header: FrameHeader {
                    version: YAMUX_VERSION,
                    msg_type: TYPE_GO_AWAY,
                    flags: 0,
                    stream_id: 0,
                    length: 0,
                },
                payload: Vec::new(),
            })
            .await;
        let _ = self.out_tx.send(OutboundFrame::Shutdown).await;
    }
}

type BoxFut<T> = Pin<Box<dyn std::future::Future<Output = T> + Send>>;

pub struct YamuxStream {
    stream_id: u32,
    shared: Arc<StreamShared>,
    out_tx: mpsc::Sender<OutboundFrame>,
    streams: Arc<Mutex<HashMap<u32, Arc<StreamShared>>>>,
    session_closed: Arc<AtomicBool>,
    write_closed: bool,
    pending_read_future: Option<BoxFut<io::Result<Vec<u8>>>>,
    pending_write_future: Option<BoxFut<io::Result<usize>>>,
}

impl AsyncRead for YamuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let max_len = buf.remaining();
        if self.pending_read_future.is_none() {
            let shared = self.shared.clone();
            let out_tx = self.out_tx.clone();
            let stream_id = self.stream_id;
            self.pending_read_future = Some(Box::pin(async move {
                loop {
                    let notified = shared.recv_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    {
                        let mut rb = shared.recv_buf.lock().await;
                        if !rb.is_empty() {
                            let take = rb.len().min(max_len);
                            let mut out = Vec::with_capacity(take);
                            for _ in 0..take {
                                if let Some(b) = rb.pop_front() {
                                    out.push(b);
                                }
                            }
                            drop(rb);
                            let acc = shared
                                .unacked_recv
                                .fetch_add(take as u32, Ordering::AcqRel)
                                + take as u32;
                            if acc >= WINDOW_UPDATE_THRESHOLD {
                                let delta = shared.unacked_recv.swap(0, Ordering::AcqRel);
                                if delta > 0 {
                                    let _ = out_tx.try_send(OutboundFrame::Raw {
                                        header: FrameHeader {
                                            version: YAMUX_VERSION,
                                            msg_type: TYPE_WINDOW_UPDATE,
                                            flags: 0,
                                            stream_id,
                                            length: delta,
                                        },
                                        payload: Vec::new(),
                                    });
                                }
                            }
                            return Ok(out);
                        }
                    }
                    if shared.recv_closed.load(Ordering::Acquire) {
                        return Ok(Vec::new());
                    }
                    notified.await;
                }
            }));
        }

        let fut = self.pending_read_future.as_mut().unwrap();

        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                self.pending_read_future = None;
                match res {
                    Ok(bytes) => {
                        buf.put_slice(&bytes);
                        Poll::Ready(Ok(()))
                    }
                    Err(e) => Poll::Ready(Err(e)),
                }
            }
        }
    }
}

impl AsyncWrite for YamuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_closed || self.session_closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "yamux stream closed",
            )));
        }

        if self.pending_write_future.is_none() {
            let payload = data[..data.len().min(MAX_DATA_CHUNK)].to_vec();
            let shared = self.shared.clone();
            let out_tx = self.out_tx.clone();
            let stream_id = self.stream_id;
            let session_closed = self.session_closed.clone();
            self.pending_write_future = Some(Box::pin(async move {
                loop {
                    let notified = shared.send_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if shared.recv_reset.load(Ordering::Acquire)
                        || session_closed.load(Ordering::Acquire)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "yamux stream reset",
                        ));
                    }
                    let cur = shared.send_window.load(Ordering::Acquire);
                    if cur > 0 {
                        let send_len = (payload.len() as u32).min(cur) as usize;
                        shared
                            .send_window
                            .fetch_sub(send_len as u32, Ordering::AcqRel);
                        let chunk = payload[..send_len].to_vec();
                        out_tx
                            .send(OutboundFrame::Raw {
                                header: FrameHeader {
                                    version: YAMUX_VERSION,
                                    msg_type: TYPE_DATA,
                                    flags: 0,
                                    stream_id,
                                    length: chunk.len() as u32,
                                },
                                payload: chunk,
                            })
                            .await
                            .map_err(|_| {
                                io::Error::new(io::ErrorKind::BrokenPipe, "yamux writer closed")
                            })?;
                        return Ok(send_len);
                    }
                    notified.await;
                }
            }));
        }

        let fut = self.pending_write_future.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                self.pending_write_future = None;
                Poll::Ready(res)
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            let _ = self.out_tx.try_send(OutboundFrame::Raw {
                header: FrameHeader {
                    version: YAMUX_VERSION,
                    msg_type: TYPE_WINDOW_UPDATE,
                    flags: FLAG_FIN,
                    stream_id: self.stream_id,
                    length: 0,
                },
                payload: Vec::new(),
            });
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for YamuxStream {
    fn drop(&mut self) {
        if !self.write_closed && !self.session_closed.load(Ordering::Acquire) {
            let _ = self.out_tx.try_send(OutboundFrame::Raw {
                header: FrameHeader {
                    version: YAMUX_VERSION,
                    msg_type: TYPE_WINDOW_UPDATE,
                    flags: FLAG_RST,
                    stream_id: self.stream_id,
                    length: 0,
                },
                payload: Vec::new(),
            });
        }
        let streams = self.streams.clone();
        let id = self.stream_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                streams.lock().await.remove(&id);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn frame_header_roundtrip() {
        let h = FrameHeader {
            version: 0,
            msg_type: TYPE_DATA,
            flags: FLAG_SYN | FLAG_FIN,
            stream_id: 7,
            length: 12345,
        };
        assert_eq!(FrameHeader::decode(&h.encode()), h);
    }

    #[tokio::test]
    async fn client_stream_echo_and_ping_ack() {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let session = YamuxSession::new_client(client_io);

        let server_task = tokio::spawn(async move {
            let mut hdr_buf = [0u8; HEADER_LEN];
            // Expect SYN
            server_io.read_exact(&mut hdr_buf).await.unwrap();
            let syn = FrameHeader::decode(&hdr_buf);
            assert_eq!(syn.msg_type, TYPE_WINDOW_UPDATE);
            assert_eq!(syn.flags, FLAG_SYN);
            assert_eq!(syn.stream_id, 1);

            // Send server Ping and expect ACK
            let ping = FrameHeader {
                version: 0,
                msg_type: TYPE_PING,
                flags: FLAG_SYN,
                stream_id: 0,
                length: 42,
            };
            server_io.write_all(&ping.encode()).await.unwrap();

            // Read Data + Ping ACK (order may vary)
            let mut got_ack = false;
            let mut got_data = Vec::new();
            while !got_ack || got_data.is_empty() {
                server_io.read_exact(&mut hdr_buf).await.unwrap();
                let h = FrameHeader::decode(&hdr_buf);
                match h.msg_type {
                    TYPE_PING => {
                        assert_eq!(h.flags, FLAG_ACK);
                        assert_eq!(h.length, 42);
                        got_ack = true;
                    }
                    TYPE_DATA => {
                        let mut p = vec![0u8; h.length as usize];
                        server_io.read_exact(&mut p).await.unwrap();
                        got_data.extend_from_slice(&p);
                    }
                    _ => panic!("unexpected frame {:?}", h),
                }
            }
            assert_eq!(got_data, b"hello yamux");

            // Echo back
            let reply = FrameHeader {
                version: 0,
                msg_type: TYPE_DATA,
                flags: FLAG_FIN,
                stream_id: 1,
                length: got_data.len() as u32,
            };
            server_io.write_all(&reply.encode()).await.unwrap();
            server_io.write_all(&got_data).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let mut st = session.open_stream().await.unwrap();
        st.write_all(b"hello yamux").await.unwrap();
        let mut resp = Vec::new();
        st.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"hello yamux");
        st.shutdown().await.unwrap();
        server_task.await.unwrap();
        session.close().await;
    }
}
