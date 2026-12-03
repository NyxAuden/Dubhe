use super::*;
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as TokioTcpListener, TcpStream, UdpSocket as TokioUdpSocket};

const SERVER_SECRET: [u8; 32] = [7u8; 32];
const CLIENT_SECRET: [u8; 32] = [9u8; 32];
const OTHER_SECRET: [u8; 32] = [13u8; 32];

fn public_of(secret: &[u8; 32]) -> [u8; 32] {
    x25519::PublicKey::from(&x25519::StaticSecret::from(*secret)).to_bytes()
}

fn base64_key(key: &[u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(key)
}

struct LoopbackDialer {
    tcp: SocketAddr,
    udp: SocketAddr,
}

impl OutboundDialer for LoopbackDialer {
    fn dial_tcp(
        &self,
        _target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn RelayTcp>>> + Send + '_>> {
        Box::pin(async move {
            let stream = TcpStream::connect(self.tcp).await?;
            Ok(Box::new(stream) as Box<dyn RelayTcp>)
        })
    }

    fn dial_udp(
        &self,
        _target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn RelayUdp>>> + Send + '_>> {
        Box::pin(async move {
            let socket = TokioUdpSocket::bind("127.0.0.1:0").await?;
            socket.connect(self.udp).await?;
            Ok(Box::new(ConnectedUdpSocket(socket)) as Box<dyn RelayUdp>)
        })
    }
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(length) => {
                            if stream.write_all(&buffer[..length]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    address
}

async fn spawn_udp_echo() -> SocketAddr {
    let socket = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            if socket.send_to(&buffer[..length], peer).await.is_err() {
                return;
            }
        }
    });
    address
}

fn server_config(local: &str, peer_allowed: &str, peer_public: [u8; 32]) -> WireguardServerConfig {
    let peer = WireguardPeerConfig::new(peer_public, vec![peer_allowed.parse::<IpNet>().unwrap()])
        .with_keepalive_secs(Some(2));
    let mut config =
        WireguardServerConfig::new(SERVER_SECRET, vec![local.parse::<IpNet>().unwrap()])
            .with_peer(peer);
    config.max_queued_datagrams = 128;
    config.peer_idle_timeout = Duration::from_secs(30);
    config
}

async fn start_server(
    config: WireguardServerConfig,
    tcp_echo: SocketAddr,
    udp_echo: SocketAddr,
) -> (
    Arc<WireguardServer>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dialer = Arc::new(LoopbackDialer {
        tcp: tcp_echo,
        udp: udp_echo,
    });
    let server = Arc::new(WireguardServer::new(socket, config, dialer).unwrap());
    let task = server.spawn();
    (server, task)
}

// ---- 测试用的最小 WireGuard 客户端（boringtun + smoltcp） ----

struct TestClient {
    udp: TokioUdpSocket,
    server: SocketAddr,
    tunn: Tunn,
    interface: Interface,
    device: DeviceState,
    sockets: SocketSet<'static>,
    pending: VecDeque<Vec<u8>>,
    local_ip: IpAddress,
    next_port: u16,
}

impl TestClient {
    async fn new(secret: [u8; 32], local_cidr: &str, server: SocketAddr) -> Self {
        let network = local_cidr.parse::<IpNet>().unwrap();
        let local_ip = to_smoltcp_ip(network.addr());
        let mut device = DeviceState {
            mtu: 1420,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut interface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::now(),
        );
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(local_ip, network.prefix_len()))
                .unwrap();
        });
        match network {
            IpNet::V4(network) => {
                interface
                    .routes_mut()
                    .add_default_ipv4_route(Ipv4Address::from(network.addr().octets()))
                    .unwrap();
            }
            IpNet::V6(network) => {
                interface
                    .routes_mut()
                    .add_default_ipv6_route(Ipv6Address::from(network.addr().octets()))
                    .unwrap();
            }
        }
        let tunn = Tunn::new(
            x25519::StaticSecret::from(secret),
            x25519::PublicKey::from(public_of(&SERVER_SECRET)),
            None,
            Some(2),
            0x42,
            None,
        );
        let udp = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        Self {
            udp,
            server,
            tunn,
            interface,
            device,
            sockets: SocketSet::new(Vec::new()),
            pending: VecDeque::new(),
            local_ip,
            next_port: 40_000,
        }
    }

    fn pump(&mut self) -> io::Result<()> {
        let mut buffer = [0u8; DATAGRAM];
        loop {
            match self.udp.try_recv_from(&mut buffer) {
                Ok((length, _)) => {
                    let mut scratch = [0u8; DATAGRAM];
                    let mut result = self.tunn.decapsulate(None, &buffer[..length], &mut scratch);
                    loop {
                        match result {
                            TunnResult::Done | TunnResult::Err(_) => break,
                            TunnResult::WriteToNetwork(data) => {
                                self.pending.push_back(data.to_vec());
                                result = self.tunn.decapsulate(None, &[], &mut scratch);
                            }
                            TunnResult::WriteToTunnelV4(data, _)
                            | TunnResult::WriteToTunnelV6(data, _) => {
                                self.device.rx.push_back(data.to_vec());
                                result = self.tunn.decapsulate(None, &[], &mut scratch);
                            }
                        }
                    }
                }
                Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }

        let mut scratch = [0u8; DATAGRAM];
        if let TunnResult::WriteToNetwork(data) = self.tunn.update_timers(&mut scratch) {
            self.pending.push_back(data.to_vec());
        }

        let now = SmolInstant::now();
        self.interface
            .poll(now, &mut self.device, &mut self.sockets);

        while let Some(packet) = self.device.tx.pop_front() {
            let mut scratch = [0u8; DATAGRAM];
            if let TunnResult::WriteToNetwork(data) = self.tunn.encapsulate(&packet, &mut scratch) {
                self.pending.push_back(data.to_vec());
            }
        }

        while let Some(datagram) = self.pending.front() {
            match self.udp.try_send_to(datagram, self.server) {
                Ok(_) => {
                    self.pending.pop_front();
                }
                Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    async fn spin<F>(&mut self, mut condition: F) -> io::Result<()>
    where
        F: FnMut(&Self) -> bool,
    {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            self.pump()?;
            if condition(self) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "测试客户端等待超时",
                ));
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    fn allocate_port(&mut self) -> u16 {
        let port = self.next_port;
        self.next_port = if self.next_port >= 60_000 {
            40_000
        } else {
            self.next_port + 1
        };
        port
    }

    async fn connect_tcp(&mut self, destination: SocketAddr) -> io::Result<SocketHandle> {
        let port = self.allocate_port();
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
        );
        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(10)));
        socket
            .connect(
                self.interface.context(),
                IpEndpoint::new(to_smoltcp_ip(destination.ip()), destination.port()),
                IpListenEndpoint {
                    addr: Some(self.local_ip),
                    port,
                },
            )
            .map_err(|error| io::Error::other(format!("测试客户端 connect 失败: {error:?}")))?;
        let handle = self.sockets.add(socket);
        self.spin(|client| {
            matches!(
                client.sockets.get::<tcp::Socket>(handle).state(),
                tcp::State::Established
            )
        })
        .await?;
        Ok(handle)
    }

    async fn tcp_write_all(&mut self, handle: SocketHandle, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            self.pump()?;
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if socket.may_send() {
                match socket.send_slice(data) {
                    Ok(length) => data = &data[length..],
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
            } else {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
        // 推进协议栈，确保数据进入隧道并完成 UDP 发送。
        for _ in 0..3 {
            self.pump()?;
        }
        Ok(())
    }

    async fn tcp_read_exact(&mut self, handle: SocketHandle, output: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        let deadline = Instant::now() + Duration::from_secs(5);
        while filled < output.len() {
            self.pump()?;
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if socket.can_recv() {
                let length = socket
                    .recv_slice(&mut output[filled..])
                    .map_err(|error| io::Error::other(format!("测试客户端读取失败: {error:?}")))?;
                filled += length;
            } else if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "测试客户端读取超时",
                ));
            } else {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
        Ok(())
    }

    fn bind_udp(&mut self, port: u16) -> io::Result<SocketHandle> {
        let mut socket = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; UDP_BUFFER]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; UDP_BUFFER]),
        );
        socket
            .bind(IpListenEndpoint {
                addr: Some(self.local_ip),
                port,
            })
            .map_err(|error| io::Error::other(format!("测试客户端 UDP bind 失败: {error:?}")))?;
        Ok(self.sockets.add(socket))
    }

    fn send_udp(
        &mut self,
        handle: SocketHandle,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        let socket = self.sockets.get_mut::<udp::Socket>(handle);
        socket
            .send_slice(
                payload,
                IpEndpoint::new(to_smoltcp_ip(destination.ip()), destination.port()),
            )
            .map_err(|error| io::Error::other(format!("测试客户端 UDP 发送失败: {error:?}")))?;
        Ok(())
    }

    async fn recv_udp(&mut self, handle: SocketHandle) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            self.pump()?;
            let socket = self.sockets.get_mut::<udp::Socket>(handle);
            if socket.can_recv() {
                let mut buffer = vec![0u8; 4096];
                let (length, _) = socket.recv_slice(&mut buffer).map_err(|error| {
                    io::Error::other(format!("测试客户端 UDP 读取失败: {error:?}"))
                })?;
                buffer.truncate(length);
                return Ok(buffer);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "测试客户端 UDP 读取超时",
                ));
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    fn force_handshake(&mut self) {
        let mut scratch = [0u8; DATAGRAM];
        if let TunnResult::WriteToNetwork(data) =
            self.tunn.format_handshake_initiation(&mut scratch, true)
        {
            self.pending.push_back(data.to_vec());
        }
    }
}

async fn wait_for_stats<F>(server: &Arc<WireguardServer>, mut predicate: F)
where
    F: FnMut(&WireguardServerStats) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if predicate(&server.stats()) {
            return;
        }
        if Instant::now() >= deadline {
            panic!("等待服务端统计超时: {:?}", server.stats());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn tcp_echo_over_ipv4_tunnel() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let (server, task) = start_server(
        server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET)),
        tcp_echo,
        udp_echo,
    )
    .await;
    let server_addr = server.local_addr().unwrap();

    let mut client = TestClient::new(CLIENT_SECRET, "10.66.0.2/24", server_addr).await;
    let handle = client
        .connect_tcp("10.66.0.1:8080".parse().unwrap())
        .await
        .unwrap();
    client
        .tcp_write_all(handle, b"hello wireguard")
        .await
        .unwrap();
    let mut reply = [0u8; 15];
    client.tcp_read_exact(handle, &mut reply).await.unwrap();
    assert_eq!(&reply, b"hello wireguard");

    wait_for_stats(&server, |stats| stats.completed_handshakes >= 1).await;
    assert!(server.stats().tcp_connections >= 1);
    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn udp_echo_over_ipv4_tunnel() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let (server, task) = start_server(
        server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET)),
        tcp_echo,
        udp_echo,
    )
    .await;
    let server_addr = server.local_addr().unwrap();

    let mut client = TestClient::new(CLIENT_SECRET, "10.66.0.2/24", server_addr).await;
    let handle = client.bind_udp(55_555).unwrap();
    client
        .send_udp(handle, "10.66.0.1:9999".parse().unwrap(), b"ping")
        .unwrap();
    let reply = client.recv_udp(handle).await.unwrap();
    assert_eq!(&reply, b"ping");
    assert!(server.stats().udp_associations >= 1);

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn tcp_echo_over_ipv6_tunnel() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let (server, task) = start_server(
        server_config("fd00::1/64", "fd00::2/128", public_of(&CLIENT_SECRET)),
        tcp_echo,
        udp_echo,
    )
    .await;
    let server_addr = server.local_addr().unwrap();

    let mut client = TestClient::new(CLIENT_SECRET, "fd00::2/64", server_addr).await;
    let handle = client
        .connect_tcp("[fd00::1]:8080".parse().unwrap())
        .await
        .unwrap();
    client.tcp_write_all(handle, b"ipv6 hello").await.unwrap();
    let mut reply = [0u8; 10];
    client.tcp_read_exact(handle, &mut reply).await.unwrap();
    assert_eq!(&reply, b"ipv6 hello");

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn udp_associations_are_bounded_and_reused() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let mut config = server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET));
    config.max_udp_associations = 1;
    let (server, task) = start_server(config, tcp_echo, udp_echo).await;
    let server_addr = server.local_addr().unwrap();

    let mut client = TestClient::new(CLIENT_SECRET, "10.66.0.2/24", server_addr).await;
    let handle = client.bind_udp(55_555).unwrap();
    for _ in 0..3 {
        client
            .send_udp(handle, "10.66.0.1:9999".parse().unwrap(), b"ping")
            .unwrap();
        assert_eq!(client.recv_udp(handle).await.unwrap(), b"ping");
    }
    assert_eq!(server.stats().udp_associations, 1);

    // 第二条关联超过上限，必须失败关闭且不影响已有流。
    client
        .send_udp(handle, "10.66.0.1:9998".parse().unwrap(), b"other")
        .unwrap();
    let deadline = Instant::now() + Duration::from_millis(200);
    while Instant::now() < deadline {
        client.pump().unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(server.stats().udp_associations, 1);
    assert!(server.stats().dropped_datagrams >= 1);

    client
        .send_udp(handle, "10.66.0.1:9999".parse().unwrap(), b"again")
        .unwrap();
    assert_eq!(client.recv_udp(handle).await.unwrap(), b"again");

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn malformed_datagrams_fail_closed() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let (server, task) = start_server(
        server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET)),
        tcp_echo,
        udp_echo,
    )
    .await;
    let server_addr = server.local_addr().unwrap();

    let sender = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender.send_to(&[0u8; 3], server_addr).await.unwrap();
    sender.send_to(&[1u8, 0, 0, 0], server_addr).await.unwrap();
    sender.send_to(&[4u8; 31], server_addr).await.unwrap();
    wait_for_stats(&server, |stats| stats.invalid_packets >= 3).await;
    assert_eq!(server.stats().completed_handshakes, 0);

    // 服务端仍可服务合法客户端。
    let mut client = TestClient::new(CLIENT_SECRET, "10.66.0.2/24", server_addr).await;
    let tcp = client
        .connect_tcp("10.66.0.1:8080".parse().unwrap())
        .await
        .unwrap();
    client.tcp_write_all(tcp, b"ok").await.unwrap();
    let mut reply = [0u8; 2];
    client.tcp_read_exact(tcp, &mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn idle_peer_is_expired_and_can_rehandshake() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let mut config = server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET));
    config.peer_idle_timeout = Duration::from_secs(1);
    let (server, task) = start_server(config, tcp_echo, udp_echo).await;
    let server_addr = server.local_addr().unwrap();

    let mut client = TestClient::new(CLIENT_SECRET, "10.66.0.2/24", server_addr).await;
    let tcp = client
        .connect_tcp("10.66.0.1:8080".parse().unwrap())
        .await
        .unwrap();
    client.tcp_write_all(tcp, b"one").await.unwrap();
    let mut reply = [0u8; 3];
    client.tcp_read_exact(tcp, &mut reply).await.unwrap();
    wait_for_stats(&server, |stats| stats.completed_handshakes >= 1).await;

    // 停止客户端活动，等待 peer idle 清理。
    wait_for_stats(&server, |stats| stats.expired_peers >= 1).await;

    // 新客户端重新握手后仍可建立 TCP。
    let mut fresh = TestClient::new(CLIENT_SECRET, "10.66.0.2/24", server_addr).await;
    let tcp = fresh
        .connect_tcp("10.66.0.1:8080".parse().unwrap())
        .await
        .unwrap();
    fresh.tcp_write_all(tcp, b"two").await.unwrap();
    let mut reply = [0u8; 3];
    fresh.tcp_read_exact(tcp, &mut reply).await.unwrap();

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn multiple_peers_use_independent_sessions() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let mut config =
        WireguardServerConfig::new(SERVER_SECRET, vec!["10.66.0.1/24".parse().unwrap()])
            .with_peer(WireguardPeerConfig::new(
                public_of(&CLIENT_SECRET),
                vec!["10.66.0.2/32".parse().unwrap()],
            ))
            .with_peer(WireguardPeerConfig::new(
                public_of(&OTHER_SECRET),
                vec!["10.66.0.3/32".parse().unwrap()],
            ));
    config.peer_idle_timeout = Duration::from_secs(30);
    let (server, task) = start_server(config, tcp_echo, udp_echo).await;
    let server_addr = server.local_addr().unwrap();

    let mut first = TestClient::new(CLIENT_SECRET, "10.66.0.2/24", server_addr).await;
    let mut second = TestClient::new(OTHER_SECRET, "10.66.0.3/24", server_addr).await;
    let first_tcp = first
        .connect_tcp("10.66.0.1:8080".parse().unwrap())
        .await
        .unwrap();
    let second_tcp = second
        .connect_tcp("10.66.0.1:8081".parse().unwrap())
        .await
        .unwrap();

    first.tcp_write_all(first_tcp, b"peer-a").await.unwrap();
    second.tcp_write_all(second_tcp, b"peer-b").await.unwrap();
    let mut reply = [0u8; 6];
    first.tcp_read_exact(first_tcp, &mut reply).await.unwrap();
    assert_eq!(&reply, b"peer-a");
    second.tcp_read_exact(second_tcp, &mut reply).await.unwrap();
    assert_eq!(&reply, b"peer-b");

    wait_for_stats(&server, |stats| stats.completed_handshakes >= 2).await;
    assert!(server.stats().tcp_connections >= 2);

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn unknown_peer_handshake_is_dropped() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let (server, task) = start_server(
        server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET)),
        tcp_echo,
        udp_echo,
    )
    .await;
    let server_addr = server.local_addr().unwrap();

    let attacker_udp = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut attacker = Tunn::new(
        x25519::StaticSecret::from(OTHER_SECRET),
        x25519::PublicKey::from(public_of(&SERVER_SECRET)),
        None,
        None,
        0x99,
        None,
    );
    let mut scratch = [0u8; DATAGRAM];
    let TunnResult::WriteToNetwork(init) =
        attacker.format_handshake_initiation(&mut scratch, false)
    else {
        panic!("未生成握手初始化");
    };
    attacker_udp.send_to(init, server_addr).await.unwrap();

    wait_for_stats(&server, |stats| stats.unknown_peers >= 1).await;
    assert_eq!(server.stats().completed_handshakes, 0);

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn replayed_handshake_is_rejected_and_traffic_continues() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let (server, task) = start_server(
        server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET)),
        tcp_echo,
        udp_echo,
    )
    .await;
    let server_addr = server.local_addr().unwrap();

    // 用同一身份通过独立 socket 发送一次 init，并保存字节用于重放。
    let replay_socket = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut replay_tun = Tunn::new(
        x25519::StaticSecret::from(CLIENT_SECRET),
        x25519::PublicKey::from(public_of(&SERVER_SECRET)),
        None,
        None,
        0x77,
        None,
    );
    let mut scratch = [0u8; DATAGRAM];
    let TunnResult::WriteToNetwork(init) =
        replay_tun.format_handshake_initiation(&mut scratch, false)
    else {
        panic!("未生成握手初始化");
    };
    let init = init.to_vec();
    replay_socket.send_to(&init, server_addr).await.unwrap();
    wait_for_stats(&server, |stats| stats.completed_handshakes >= 1).await;

    let before = server.stats().invalid_packets;
    replay_socket.send_to(&init, server_addr).await.unwrap();
    wait_for_stats(&server, |stats| stats.invalid_packets > before).await;

    // 正常客户端仍能建立连接与收发。
    let mut client = TestClient::new(CLIENT_SECRET, "10.66.0.2/24", server_addr).await;
    let handle = client
        .connect_tcp("10.66.0.1:8080".parse().unwrap())
        .await
        .unwrap();
    client.tcp_write_all(handle, b"still alive").await.unwrap();
    let mut reply = [0u8; 11];
    client.tcp_read_exact(handle, &mut reply).await.unwrap();
    assert_eq!(&reply, b"still alive");

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn idle_cleanup_keeps_handshake_replay_high_water_mark() {
    let echo = spawn_tcp_echo().await;
    let (server, task) = start_server(
        server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET)),
        echo,
        spawn_udp_echo().await,
    )
    .await;
    let socket = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut initiator = Tunn::new(
        x25519::StaticSecret::from(CLIENT_SECRET),
        x25519::PublicKey::from(public_of(&SERVER_SECRET)),
        None,
        None,
        0x77,
        None,
    );
    let mut scratch = vec![0u8; DATAGRAM];
    let TunnResult::WriteToNetwork(init) =
        initiator.format_handshake_initiation(&mut scratch, false)
    else {
        panic!("缺少握手初始化")
    };
    let init = init.to_vec();
    socket
        .send_to(&init, server.local_addr().unwrap())
        .await
        .unwrap();
    wait_for_stats(&server, |stats| stats.completed_handshakes == 1).await;
    {
        let mut inner = server.inner.lock().unwrap_or_else(poisoned);
        server.reset_peer(&mut inner, 0);
    }
    let invalid = server.stats().invalid_packets;
    socket
        .send_to(&init, server.local_addr().unwrap())
        .await
        .unwrap();
    wait_for_stats(&server, |stats| stats.invalid_packets > invalid).await;
    assert_eq!(
        server.stats().completed_handshakes,
        1,
        "空闲清理不能重新接受旧 init"
    );
    server.shutdown();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn tcp_client_half_close_still_receives_response() {
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let responder = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request-until-fin");
        stream.write_all(b"response-after-fin").await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let (server, task) = start_server(
        server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET)),
        target,
        spawn_udp_echo().await,
    )
    .await;
    let mut client =
        TestClient::new(CLIENT_SECRET, "10.66.0.2/24", server.local_addr().unwrap()).await;
    let stream = client
        .connect_tcp("10.66.0.1:8080".parse().unwrap())
        .await
        .unwrap();
    client
        .tcp_write_all(stream, b"request-until-fin")
        .await
        .unwrap();
    client.sockets.get_mut::<tcp::Socket>(stream).close();
    let mut response = [0u8; 18];
    client.tcp_read_exact(stream, &mut response).await.unwrap();
    assert_eq!(&response, b"response-after-fin");
    responder.await.unwrap();
    server.shutdown();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn shutdown_cancels_pending_dials_and_joins_children() {
    struct PendingDialer(Arc<std::sync::atomic::AtomicUsize>);
    struct Active(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for Active {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    impl OutboundDialer for PendingDialer {
        fn dial_tcp(
            &self,
            _: SocketAddr,
        ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn RelayTcp>>> + Send + '_>> {
            Box::pin(async {
                self.0.fetch_add(1, Ordering::SeqCst);
                let _active = Active(self.0.clone());
                std::future::pending().await
            })
        }
        fn dial_udp(
            &self,
            _: SocketAddr,
        ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn RelayUdp>>> + Send + '_>> {
            Box::pin(async {
                self.0.fetch_add(1, Ordering::SeqCst);
                let _active = Active(self.0.clone());
                std::future::pending().await
            })
        }
    }
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server = Arc::new(
        WireguardServer::new(
            socket,
            server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET)),
            Arc::new(PendingDialer(active.clone())),
        )
        .unwrap(),
    );
    let task = server.spawn();
    let address = server.local_addr().unwrap();
    let mut client = TestClient::new(CLIENT_SECRET, "10.66.0.2/24", address).await;
    let _tcp = client
        .connect_tcp("10.66.0.1:8080".parse().unwrap())
        .await
        .unwrap();
    let udp = client.bind_udp(40_100).unwrap();
    client
        .send_udp(udp, "10.66.0.1:8081".parse().unwrap(), b"pending")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while active.load(Ordering::SeqCst) != 2 {
            client.pump().unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    server.shutdown();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert!(server.relays.lock().unwrap_or_else(poisoned).is_empty());
    assert_eq!(server.stats().tcp_connections, 0);
    assert_eq!(server.stats().udp_associations, 0);
    drop(server);
    UdpSocket::bind(address)
        .await
        .expect("停机后应释放监听端口");
}

#[test]
fn packet_validation_rejects_corruption_before_nat() {
    let good = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 66, 0, 2),
        Ipv4Addr::new(10, 66, 0, 1),
        40_000,
        80,
        0x02,
    );
    assert!(valid_packet_checksums(&good));
    let mut bad = good.clone();
    bad[8] ^= 1;
    assert!(!valid_packet_checksums(&bad), "错误 IPv4 头校验和");
    let mut bad = good;
    bad[24] ^= 1;
    assert!(!valid_packet_checksums(&bad), "错误 TCP 校验和");
    let mut bad = build_ipv6_udp_packet(
        "fd00::2".parse().unwrap(),
        "fd00::1".parse().unwrap(),
        40_000,
        53,
    );
    assert!(valid_packet_checksums(&bad));
    bad[46..48].fill(0);
    assert!(!valid_packet_checksums(&bad), "IPv6 UDP 不能省略校验和");
}

#[tokio::test]
async fn session_rekey_keeps_tcp_connection_working() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let (server, task) = start_server(
        server_config("10.66.0.1/24", "10.66.0.2/32", public_of(&CLIENT_SECRET)),
        tcp_echo,
        udp_echo,
    )
    .await;
    let server_addr = server.local_addr().unwrap();

    let mut client = TestClient::new(CLIENT_SECRET, "10.66.0.2/24", server_addr).await;
    let handle = client
        .connect_tcp("10.66.0.1:8080".parse().unwrap())
        .await
        .unwrap();
    client.tcp_write_all(handle, b"first").await.unwrap();
    let mut reply = [0u8; 5];
    client.tcp_read_exact(handle, &mut reply).await.unwrap();
    assert_eq!(&reply, b"first");
    wait_for_stats(&server, |stats| stats.completed_handshakes >= 1).await;

    // 强制一轮新的握手，boringtun 会分配新的接收索引并轮换密钥。
    client.force_handshake();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        client.pump().unwrap();
        if server.stats().completed_handshakes >= 2 {
            break;
        }
        if Instant::now() >= deadline {
            panic!("等待重新握手超时: {:?}", server.stats());
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    client.tcp_write_all(handle, b"second").await.unwrap();
    let mut reply = [0u8; 6];
    client.tcp_read_exact(handle, &mut reply).await.unwrap();
    assert_eq!(&reply, b"second");

    server.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

#[test]
fn config_rejects_unbounded_or_invalid_values() {
    let public = public_of(&CLIENT_SECRET);
    let peer = WireguardPeerConfig::new(public, vec!["10.0.0.2/32".parse().unwrap()]);
    let duplicate = peer.clone();
    let config = WireguardServerConfig::new(SERVER_SECRET, vec!["10.0.0.1/24".parse().unwrap()])
        .with_peer(peer)
        .with_peer(duplicate);
    assert_eq!(
        WireguardServerConfig::validate(&config).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );

    let mut empty = WireguardServerConfig::new(SERVER_SECRET, Vec::new());
    assert!(empty.validate().is_err());
    empty.local_addresses.push("10.0.0.1/24".parse().unwrap());

    let mut too_many = empty.clone();
    too_many.max_peers = 1;
    too_many.peers.push(WireguardPeerConfig::new(
        public_of(&CLIENT_SECRET),
        vec!["10.0.0.2/32".parse().unwrap()],
    ));
    too_many.peers.push(WireguardPeerConfig::new(
        public_of(&OTHER_SECRET),
        vec!["10.0.0.3/32".parse().unwrap()],
    ));
    assert!(too_many.validate().is_err());

    let mut zero_queue = empty;
    zero_queue.max_queued_datagrams = 0;
    assert!(zero_queue.validate().is_err());
}

#[test]
fn base64_key_parser_matches_boringtun_shape() {
    let encoded = base64_key(&CLIENT_SECRET);
    assert_eq!(parse_base64_key(&encoded).unwrap(), CLIENT_SECRET);
    assert!(parse_base64_key("not base64").is_err());
    assert!(parse_base64_key(&base64::engine::general_purpose::STANDARD.encode([0u8; 3])).is_err());
}

#[test]
fn ip_rewrites_recompute_checksums() {
    // 手工构造一个 IPv4/TCP SYN 报文并做双向重写。
    let mut packet = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 66, 0, 2),
        Ipv4Addr::new(93, 184, 216, 34),
        40_000,
        80,
        0x02,
    );
    assert!(rewrite_destination(
        &mut packet,
        "10.66.0.1".parse().unwrap(),
        49_152
    ));
    let info = inspect_packet(&packet).unwrap();
    assert_eq!(info.destination, "10.66.0.1:49152".parse().unwrap());
    let checksum = u16::from_be_bytes([packet[36], packet[37]]);
    assert_ne!(checksum, 0);
    assert!(rewrite_source(
        &mut packet,
        "93.184.216.34".parse().unwrap(),
        80
    ));
    let info = inspect_packet(&packet).unwrap();
    assert_eq!(info.source, "93.184.216.34:80".parse().unwrap());

    // IPv6/UDP 版本。
    let mut packet = build_ipv6_udp_packet(
        "fd00::2".parse().unwrap(),
        "fd00::1".parse().unwrap(),
        50_000,
        443,
    );
    assert!(rewrite_destination(
        &mut packet,
        "fd00::1".parse().unwrap(),
        49_153
    ));
    assert!(rewrite_source(&mut packet, "fd00::1".parse().unwrap(), 443));
    let checksum = u16::from_be_bytes([packet[46], packet[47]]);
    assert_ne!(checksum, 0);
}

fn build_ipv4_tcp_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    flags: u8,
) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&40u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20..22].copy_from_slice(&source_port.to_be_bytes());
    packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = flags;
    let _ = recompute_checksums(&mut packet);
    packet
}

fn build_ipv6_udp_packet(
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
) -> Vec<u8> {
    let mut packet = vec![0u8; 48];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&8u16.to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    let IpAddr::V6(source) = source else {
        panic!("需要 IPv6 源");
    };
    let IpAddr::V6(destination) = destination else {
        panic!("需要 IPv6 目的");
    };
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40..42].copy_from_slice(&source_port.to_be_bytes());
    packet[42..44].copy_from_slice(&destination_port.to_be_bytes());
    packet[44..46].copy_from_slice(&8u16.to_be_bytes());
    let _ = recompute_checksums(&mut packet);
    packet
}
