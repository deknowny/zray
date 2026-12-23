// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

use std::env;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

const PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
const PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";
const USER_ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

type Result<T> = std::result::Result<T, BenchError>;

#[derive(Debug, Error)]
enum BenchError {
    #[error("io error during {context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("argument {name} has invalid value {value}")]
    InvalidArgument { name: &'static str, value: String },
    #[error("process {name} exited before it became ready with status {status}")]
    ProcessExited {
        name: &'static str,
        status: ExitStatus,
    },
    #[error("timed out waiting for {name} on {addr}")]
    ListenerTimeout {
        name: &'static str,
        addr: SocketAddr,
    },
    #[error("socks server returned status {status:#04x}")]
    SocksStatus { status: u8 },
    #[error("process sampling failed for pid {pid}")]
    ProcessSampling { pid: u32 },
    #[error("stream returned {received} bytes, expected {expected}")]
    ShortRead { received: usize, expected: usize },
}

#[derive(Clone, Debug)]
struct Options {
    zray_bin: PathBuf,
    xray_bin: PathBuf,
    scenario: Scenario,
    mode: BenchMode,
    bytes_per_run: usize,
    connections: usize,
    requests: usize,
    payload_size: usize,
    chunk_size: usize,
    warmup_bytes: usize,
    sample_interval: Duration,
    only: Option<CandidateKind>,
}

impl Options {
    fn parse() -> Result<Self> {
        let mut options = Self {
            zray_bin: PathBuf::from("target/release/zray"),
            xray_bin: PathBuf::from("target/compat-bin/xray"),
            scenario: Scenario::Reality,
            mode: BenchMode::Bulk,
            bytes_per_run: 256 * 1024 * 1024,
            connections: 4,
            requests: 1000,
            payload_size: 1024,
            chunk_size: 64 * 1024,
            warmup_bytes: 8 * 1024 * 1024,
            sample_interval: Duration::from_millis(200),
            only: None,
        };

        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--zray-bin" => options.zray_bin = next_path(&mut args, "--zray-bin")?,
                "--xray-bin" => options.xray_bin = next_path(&mut args, "--xray-bin")?,
                "--scenario" => {
                    let value = next_string(&mut args, "--scenario")?;
                    options.scenario =
                        Scenario::from_str(&value).map_err(|_| BenchError::InvalidArgument {
                            name: "--scenario",
                            value,
                        })?;
                }
                "--mode" => {
                    let value = next_string(&mut args, "--mode")?;
                    options.mode =
                        BenchMode::from_str(&value).map_err(|_| BenchError::InvalidArgument {
                            name: "--mode",
                            value,
                        })?;
                }
                "--bytes" => options.bytes_per_run = next_usize(&mut args, "--bytes")?,
                "--connections" => options.connections = next_usize(&mut args, "--connections")?,
                "--requests" => options.requests = next_usize(&mut args, "--requests")?,
                "--payload" => options.payload_size = next_usize(&mut args, "--payload")?,
                "--chunk" => options.chunk_size = next_usize(&mut args, "--chunk")?,
                "--warmup" => options.warmup_bytes = next_usize(&mut args, "--warmup")?,
                "--sample-ms" => {
                    options.sample_interval =
                        Duration::from_millis(next_usize(&mut args, "--sample-ms")? as u64);
                }
                "--only" => {
                    let value = next_string(&mut args, "--only")?;
                    options.only = Some(CandidateKind::from_str(&value).map_err(|_| {
                        BenchError::InvalidArgument {
                            name: "--only",
                            value,
                        }
                    })?);
                }
                "--help" | "-h" => {
                    print_help();
                    std::process::exit(0);
                }
                other => {
                    return Err(BenchError::InvalidArgument {
                        name: "argument",
                        value: other.to_owned(),
                    });
                }
            }
        }

        if options.connections == 0 {
            return Err(BenchError::InvalidArgument {
                name: "--connections",
                value: "0".to_owned(),
            });
        }
        if options.requests == 0 {
            return Err(BenchError::InvalidArgument {
                name: "--requests",
                value: "0".to_owned(),
            });
        }
        if options.payload_size == 0 {
            return Err(BenchError::InvalidArgument {
                name: "--payload",
                value: "0".to_owned(),
            });
        }
        if options.chunk_size == 0 {
            return Err(BenchError::InvalidArgument {
                name: "--chunk",
                value: "0".to_owned(),
            });
        }
        Ok(options)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CandidateKind {
    Zray,
    Xray,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BenchMode {
    Bulk,
    Connections,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scenario {
    Freedom,
    Vless,
    Reality,
}

impl Scenario {
    const fn name(self) -> &'static str {
        match self {
            Self::Freedom => "freedom",
            Self::Vless => "vless",
            Self::Reality => "reality",
        }
    }

    const fn needs_upstream(self) -> bool {
        !matches!(self, Self::Freedom)
    }
}

impl FromStr for Scenario {
    type Err = ();

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "freedom" => Ok(Self::Freedom),
            "vless" => Ok(Self::Vless),
            "reality" => Ok(Self::Reality),
            _ => Err(()),
        }
    }
}

impl BenchMode {
    const fn name(self) -> &'static str {
        match self {
            Self::Bulk => "bulk",
            Self::Connections => "connections",
        }
    }
}

impl FromStr for BenchMode {
    type Err = ();

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "bulk" => Ok(Self::Bulk),
            "connections" => Ok(Self::Connections),
            _ => Err(()),
        }
    }
}

impl CandidateKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Zray => "zray",
            Self::Xray => "xray",
        }
    }
}

impl FromStr for CandidateKind {
    type Err = ();

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "zray" => Ok(Self::Zray),
            "xray" => Ok(Self::Xray),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ProcessSample {
    rss_kib: u64,
    cpu_percent: f64,
}

#[derive(Clone, Copy, Debug, Default)]
struct ResourceSummary {
    max_rss_kib: u64,
    avg_cpu_percent: f64,
    max_cpu_percent: f64,
    samples: usize,
}

#[derive(Clone, Copy, Debug)]
struct BenchResult {
    kind: CandidateKind,
    bytes: usize,
    elapsed: Duration,
    resources: ResourceSummary,
    connections: Option<ConnectionSummary>,
}

impl BenchResult {
    fn mib_per_second(self) -> f64 {
        let mib = self.bytes as f64 / 1024.0 / 1024.0;
        mib / self.elapsed.as_secs_f64()
    }

    fn connections_per_second(self) -> Option<f64> {
        self.connections
            .map(|summary| summary.completed as f64 / self.elapsed.as_secs_f64())
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ConnectionSummary {
    completed: usize,
    failed: usize,
    p50: Duration,
    p95: Duration,
    p99: Duration,
    max: Duration,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("benchmark failed: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let options = Options::parse()?;
    println!("scenario: {}", options.scenario.name());
    println!("mode: {}", options.mode.name());
    let echo_addr = start_echo_server().await?;
    let mut upstream = if options.scenario.needs_upstream() {
        Some(start_upstream(&options).await?)
    } else {
        None
    };
    let upstream_port = upstream.as_ref().map(|upstream| upstream.port);

    let mut results = Vec::new();
    for kind in [CandidateKind::Zray, CandidateKind::Xray] {
        if options.only.is_some_and(|only| only != kind) {
            continue;
        }
        let result = bench_candidate(kind, &options, upstream_port, echo_addr).await?;
        print_result(result);
        results.push(result);
    }

    print_comparison(&results);
    if let Some(upstream) = upstream.as_mut() {
        upstream.stop();
    }
    Ok(())
}

struct Upstream {
    process: ManagedProcess,
    config_path: PathBuf,
    port: u16,
}

impl Upstream {
    fn stop(&mut self) {
        self.process.stop();
        let _ = fs::remove_file(&self.config_path);
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn start_upstream(options: &Options) -> Result<Upstream> {
    let reserved_upstream_port = reserve_tcp_port()?;
    let upstream_port = reserved_upstream_port.port();
    let config = match options.scenario {
        Scenario::Freedom => unreachable!("freedom benchmark does not use an upstream server"),
        Scenario::Vless => xray_vless_server_config(upstream_port),
        Scenario::Reality => xray_reality_server_config(upstream_port),
    };
    let config_path = write_temp_config(&config)?;
    drop(reserved_upstream_port);
    let mut process = ManagedProcess::start(
        "xray-upstream",
        &options.xray_bin,
        &["run", "-config"],
        &config_path,
    )?;
    match options.scenario {
        Scenario::Reality => wait_for_process_alive("xray-upstream", &mut process).await?,
        Scenario::Vless => {
            wait_for_process_listener("xray-upstream", &mut process, local_addr(upstream_port))
                .await?;
        }
        Scenario::Freedom => unreachable!("freedom benchmark does not use an upstream server"),
    }

    Ok(Upstream {
        process,
        config_path,
        port: upstream_port,
    })
}

async fn bench_candidate(
    kind: CandidateKind,
    options: &Options,
    upstream_port: Option<u16>,
    echo_addr: SocketAddr,
) -> Result<BenchResult> {
    let reserved_socks_port = reserve_tcp_port()?;
    let socks_port = reserved_socks_port.port();
    let config = candidate_config(options.scenario, socks_port, upstream_port);
    let config_path = write_temp_config(&config)?;
    let binary = match kind {
        CandidateKind::Zray => &options.zray_bin,
        CandidateKind::Xray => &options.xray_bin,
    };
    drop(reserved_socks_port);
    let mut process =
        ManagedProcess::start(kind.name(), binary, &["run", "-config"], &config_path)?;
    wait_for_process_listener(kind.name(), &mut process, local_addr(socks_port)).await?;

    if options.mode == BenchMode::Bulk {
        run_socks_throughput(
            local_addr(socks_port),
            echo_addr,
            options.warmup_bytes,
            options,
        )
        .await?;
    }

    let (stop_tx, stop_rx) = watch::channel(false);
    let sampler = tokio::spawn(sample_process_until(
        process.id(),
        options.sample_interval,
        stop_rx,
    ));
    let started = Instant::now();
    let measured = match options.mode {
        BenchMode::Bulk => {
            let transferred = run_socks_throughput(
                local_addr(socks_port),
                echo_addr,
                options.bytes_per_run,
                options,
            )
            .await?;
            MeasuredRun {
                bytes: transferred,
                connections: None,
            }
        }
        BenchMode::Connections => {
            run_socks_connection_bench(local_addr(socks_port), echo_addr, options).await?
        }
    };
    let elapsed = started.elapsed();
    let _ = stop_tx.send(true);
    let resources = sampler.await.unwrap_or_default();

    process.stop();
    let _ = fs::remove_file(config_path);
    Ok(BenchResult {
        kind,
        bytes: measured.bytes,
        elapsed,
        resources,
        connections: measured.connections,
    })
}

#[derive(Clone, Copy, Debug)]
struct MeasuredRun {
    bytes: usize,
    connections: Option<ConnectionSummary>,
}

async fn run_socks_throughput(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    total_bytes: usize,
    options: &Options,
) -> Result<usize> {
    let per_connection = total_bytes.div_ceil(options.connections);
    let mut tasks = Vec::with_capacity(options.connections);
    for index in 0..options.connections {
        let bytes = if index + 1 == options.connections {
            total_bytes.saturating_sub(per_connection * index)
        } else {
            per_connection
        };
        let chunk_size = options.chunk_size;
        tasks.push(tokio::spawn(async move {
            run_one_socks_stream(socks_addr, target_addr, bytes, chunk_size).await
        }));
    }

    let mut transferred = 0usize;
    for task in tasks {
        transferred += task.await.unwrap_or_else(|_| {
            Err(BenchError::Io {
                context: "benchmark task join",
                source: std::io::Error::other("task panicked"),
            })
        })?;
    }
    Ok(transferred)
}

async fn run_socks_connection_bench(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    options: &Options,
) -> Result<MeasuredRun> {
    let limit = Arc::new(Semaphore::new(options.connections));
    let mut tasks = Vec::with_capacity(options.requests);
    for _ in 0..options.requests {
        let permit = limit
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| BenchError::Io {
                context: "connection semaphore",
                source: std::io::Error::other("semaphore closed"),
            })?;
        let payload_size = options.payload_size;
        tasks.push(tokio::spawn(async move {
            let started = Instant::now();
            let transferred = run_one_socks_exchange(socks_addr, target_addr, payload_size).await?;
            drop(permit);
            Ok::<(usize, Duration), BenchError>((transferred, started.elapsed()))
        }));
    }

    let mut transferred = 0usize;
    let mut latencies = Vec::with_capacity(options.requests);
    let mut failed = 0usize;
    for task in tasks {
        match task.await {
            Ok(Ok((bytes, elapsed))) => {
                transferred += bytes;
                latencies.push(elapsed);
            }
            Ok(Err(_)) | Err(_) => {
                failed += 1;
            }
        }
    }
    latencies.sort_unstable();
    Ok(MeasuredRun {
        bytes: transferred,
        connections: Some(ConnectionSummary {
            completed: latencies.len(),
            failed,
            p50: percentile(&latencies, 50),
            p95: percentile(&latencies, 95),
            p99: percentile(&latencies, 99),
            max: latencies.last().copied().unwrap_or_default(),
        }),
    })
}

async fn run_one_socks_exchange(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    bytes: usize,
) -> Result<usize> {
    let mut stream = socks_connect(socks_addr, target_addr).await?;
    let write_chunk = vec![0xa5; bytes];
    let mut read_chunk = vec![0; bytes];
    stream
        .write_all(&write_chunk)
        .await
        .map_err(|source| BenchError::Io {
            context: "benchmark exchange write",
            source,
        })?;
    stream
        .read_exact(&mut read_chunk)
        .await
        .map_err(|source| BenchError::Io {
            context: "benchmark exchange read",
            source,
        })?;
    stream.shutdown().await.map_err(|source| BenchError::Io {
        context: "benchmark exchange shutdown",
        source,
    })?;
    Ok(bytes)
}

async fn run_one_socks_stream(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    bytes: usize,
    chunk_size: usize,
) -> Result<usize> {
    let stream = socks_connect(socks_addr, target_addr).await?;
    let (mut reader, mut writer) = stream.into_split();
    let write_chunk = vec![0xa5; chunk_size];
    let read_chunk = vec![0; chunk_size];

    let writer_task = tokio::spawn(async move {
        let mut remaining = bytes;
        while remaining > 0 {
            let current = remaining.min(write_chunk.len());
            writer
                .write_all(&write_chunk[..current])
                .await
                .map_err(|source| BenchError::Io {
                    context: "benchmark stream write",
                    source,
                })?;
            remaining -= current;
        }
        writer.shutdown().await.map_err(|source| BenchError::Io {
            context: "benchmark stream shutdown",
            source,
        })
    });

    let reader_task = tokio::spawn(async move {
        let mut received = 0usize;
        let mut buffer = read_chunk;
        while received < bytes {
            let limit = (bytes - received).min(buffer.len());
            let read =
                reader
                    .read(&mut buffer[..limit])
                    .await
                    .map_err(|source| BenchError::Io {
                        context: "benchmark stream read",
                        source,
                    })?;
            if read == 0 {
                break;
            }
            received += read;
        }
        Ok::<usize, BenchError>(received)
    });

    writer_task.await.unwrap_or_else(|_| {
        Err(BenchError::Io {
            context: "benchmark writer task join",
            source: std::io::Error::other("task panicked"),
        })
    })?;
    let received = reader_task.await.unwrap_or_else(|_| {
        Err(BenchError::Io {
            context: "benchmark reader task join",
            source: std::io::Error::other("task panicked"),
        })
    })?;
    if received != bytes {
        return Err(BenchError::ShortRead {
            received,
            expected: bytes,
        });
    }
    Ok(received)
}

async fn socks_connect(socks_addr: SocketAddr, target_addr: SocketAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(socks_addr)
        .await
        .map_err(|source| BenchError::Io {
            context: "socks tcp connect",
            source,
        })?;
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|source| BenchError::Io {
            context: "socks method write",
            source,
        })?;
    let mut method = [0; 2];
    stream
        .read_exact(&mut method)
        .await
        .map_err(|source| BenchError::Io {
            context: "socks method read",
            source,
        })?;

    let mut request = Vec::with_capacity(22);
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target_addr {
        SocketAddr::V4(addr) => {
            request.push(0x01);
            request.extend_from_slice(&addr.ip().octets());
            request.extend_from_slice(&addr.port().to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            request.push(0x04);
            request.extend_from_slice(&addr.ip().octets());
            request.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    stream
        .write_all(&request)
        .await
        .map_err(|source| BenchError::Io {
            context: "socks request write",
            source,
        })?;

    let mut header = [0; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|source| BenchError::Io {
            context: "socks reply read",
            source,
        })?;
    if header[1] != 0 {
        return Err(BenchError::SocksStatus { status: header[1] });
    }
    let address_len = match header[3] {
        0x01 => 4,
        0x03 => {
            let mut len = [0; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|source| BenchError::Io {
                    context: "socks domain length read",
                    source,
                })?;
            len[0] as usize
        }
        0x04 => 16,
        value => {
            return Err(BenchError::InvalidArgument {
                name: "socks address type",
                value: value.to_string(),
            });
        }
    };
    let mut rest = vec![0; address_len + 2];
    stream
        .read_exact(&mut rest)
        .await
        .map_err(|source| BenchError::Io {
            context: "socks bound address read",
            source,
        })?;
    Ok(stream)
}

async fn start_echo_server() -> Result<SocketAddr> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|source| BenchError::Io {
            context: "echo bind",
            source,
        })?;
    let addr = listener.local_addr().map_err(|source| BenchError::Io {
        context: "echo local address",
        source,
    })?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    Ok(addr)
}

async fn sample_process_until(
    pid: u32,
    interval: Duration,
    mut stop_rx: watch::Receiver<bool>,
) -> ResourceSummary {
    let mut summary = ResourceSummary::default();
    record_process_sample(pid, &mut summary).await;
    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(interval) => {
                if let Ok(sample) = sample_process(pid).await {
                    summary.max_rss_kib = summary.max_rss_kib.max(sample.rss_kib);
                    summary.max_cpu_percent = summary.max_cpu_percent.max(sample.cpu_percent);
                    summary.avg_cpu_percent += sample.cpu_percent;
                    summary.samples += 1;
                }
            }
        }
    }
    if summary.samples > 0 {
        summary.avg_cpu_percent /= summary.samples as f64;
    }
    summary
}

async fn record_process_sample(pid: u32, summary: &mut ResourceSummary) {
    if let Ok(sample) = sample_process(pid).await {
        summary.max_rss_kib = summary.max_rss_kib.max(sample.rss_kib);
        summary.max_cpu_percent = summary.max_cpu_percent.max(sample.cpu_percent);
        summary.avg_cpu_percent += sample.cpu_percent;
        summary.samples += 1;
    }
}

async fn sample_process(pid: u32) -> Result<ProcessSample> {
    let output = tokio::task::spawn_blocking(move || {
        Command::new("ps")
            .arg("-o")
            .arg("rss=")
            .arg("-o")
            .arg("%cpu=")
            .arg("-p")
            .arg(pid.to_string())
            .output()
    })
    .await
    .unwrap_or_else(|_| Err(std::io::Error::other("task panicked")))
    .map_err(|source| BenchError::Io {
        context: "process sample",
        source,
    })?;
    if !output.status.success() {
        return Err(BenchError::ProcessSampling { pid });
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut fields = text.split_whitespace();
    let rss_kib = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(BenchError::ProcessSampling { pid })?;
    let cpu_percent = fields
        .next()
        .and_then(|value| value.parse::<f64>().ok())
        .ok_or(BenchError::ProcessSampling { pid })?;
    Ok(ProcessSample {
        rss_kib,
        cpu_percent,
    })
}

async fn wait_for_process_listener(
    name: &'static str,
    process: &mut ManagedProcess,
    addr: SocketAddr,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = process.try_wait()? {
            return Err(BenchError::ProcessExited { name, status });
        }
        if TcpStream::connect(addr).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(BenchError::ListenerTimeout { name, addr })
}

async fn wait_for_process_alive(name: &'static str, process: &mut ManagedProcess) -> Result<()> {
    tokio::time::sleep(Duration::from_millis(500)).await;
    if let Some(status) = process.try_wait()? {
        return Err(BenchError::ProcessExited { name, status });
    }
    Ok(())
}

struct ManagedProcess {
    child: Child,
}

impl ManagedProcess {
    fn start(name: &'static str, bin: &Path, args: &[&str], config_path: &Path) -> Result<Self> {
        let mut command = Command::new(bin);
        command.args(args).arg(config_path);
        let child = command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|source| BenchError::Io {
                context: name,
                source,
            })?;
        Ok(Self { child })
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        self.child.try_wait().map_err(|source| BenchError::Io {
            context: "process wait",
            source,
        })
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ReservedTcpPort {
    listener: Option<std::net::TcpListener>,
    port: u16,
}

impl ReservedTcpPort {
    const fn port(&self) -> u16 {
        self.port
    }
}

fn reserve_tcp_port() -> Result<ReservedTcpPort> {
    let listener =
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|source| BenchError::Io {
            context: "tcp port reserve",
            source,
        })?;
    let port = listener
        .local_addr()
        .map_err(|source| BenchError::Io {
            context: "tcp port local address",
            source,
        })?
        .port();
    Ok(ReservedTcpPort {
        listener: Some(listener),
        port,
    })
}

impl Drop for ReservedTcpPort {
    fn drop(&mut self) {
        drop(self.listener.take());
    }
}

fn write_temp_config(json: &str) -> Result<PathBuf> {
    let mut path = env::temp_dir();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| BenchError::InvalidArgument {
            name: "system time",
            value: "before unix epoch".to_owned(),
        })?
        .as_nanos();
    path.push(format!("zray-bench-{}-{nanos}.json", std::process::id()));
    fs::write(&path, json).map_err(|source| BenchError::Io {
        context: "config write",
        source,
    })?;
    Ok(path)
}

fn local_addr(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn candidate_config(scenario: Scenario, socks_port: u16, upstream_port: Option<u16>) -> String {
    match scenario {
        Scenario::Freedom => candidate_freedom_config(socks_port),
        Scenario::Vless => candidate_vless_config(
            socks_port,
            upstream_port.expect("vless scenario must have upstream port"),
        ),
        Scenario::Reality => candidate_reality_config(
            socks_port,
            upstream_port.expect("reality scenario must have upstream port"),
        ),
    }
}

fn candidate_freedom_config(socks_port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": {socks_port},
                "protocol": "socks",
                "settings": {{
                    "auth": "noauth",
                    "udp": false
                }}
            }}],
            "outbounds": [{{
                "tag": "direct",
                "protocol": "freedom"
            }}]
        }}"#
    )
}

fn candidate_vless_config(socks_port: u16, upstream_port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": {socks_port},
                "protocol": "socks",
                "settings": {{
                    "auth": "noauth",
                    "udp": false
                }}
            }}],
            "outbounds": [{{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {{
                    "vnext": [{{
                        "address": "127.0.0.1",
                        "port": {upstream_port},
                        "users": [{{
                            "id": "{USER_ID}",
                            "encryption": "none"
                        }}]
                    }}]
                }}
            }}]
        }}"#
    )
}

fn candidate_reality_config(socks_port: u16, upstream_port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": {socks_port},
                "protocol": "socks",
                "settings": {{
                    "auth": "noauth",
                    "udp": false
                }}
            }}],
            "outbounds": [{{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {{
                    "vnext": [{{
                        "address": "127.0.0.1",
                        "port": {upstream_port},
                        "users": [{{
                            "id": "{USER_ID}",
                            "encryption": "none",
                            "flow": "xtls-rprx-vision"
                        }}]
                    }}]
                }},
                "streamSettings": {{
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {{
                        "serverName": "www.google.com",
                        "publicKey": "{PUBLIC_KEY}",
                        "shortId": "5eed0f1a2b3c4d6e",
                        "fingerprint": "chrome",
                        "spiderX": "/"
                    }}
                }}
            }}]
        }}"#
    )
}

fn xray_vless_server_config(port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": {port},
                "protocol": "vless",
                "settings": {{
                    "decryption": "none",
                    "clients": [{{
                        "id": "{USER_ID}"
                    }}]
                }}
            }}],
            "outbounds": [{{
                "tag": "direct",
                "protocol": "freedom"
            }}]
        }}"#
    )
}

fn xray_reality_server_config(port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": {port},
                "protocol": "vless",
                "settings": {{
                    "decryption": "none",
                    "clients": [{{
                        "id": "{USER_ID}",
                        "flow": "xtls-rprx-vision"
                    }}]
                }},
                "streamSettings": {{
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {{
                        "dest": "www.google.com:443",
                        "serverNames": ["www.google.com"],
                        "privateKey": "{PRIVATE_KEY}",
                        "shortIds": ["5eed0f1a2b3c4d6e"],
                        "maxTimeDiff": 5000
                    }}
                }}
            }}],
            "outbounds": [{{
                "tag": "direct",
                "protocol": "freedom"
            }}]
        }}"#
    )
}

fn next_path(args: &mut impl Iterator<Item = String>, name: &'static str) -> Result<PathBuf> {
    Ok(PathBuf::from(next_string(args, name)?))
}

fn next_usize(args: &mut impl Iterator<Item = String>, name: &'static str) -> Result<usize> {
    let value = next_string(args, name)?;
    value
        .parse::<usize>()
        .map_err(|_| BenchError::InvalidArgument { name, value })
}

fn next_string(args: &mut impl Iterator<Item = String>, name: &'static str) -> Result<String> {
    args.next().ok_or_else(|| BenchError::InvalidArgument {
        name,
        value: String::new(),
    })
}

fn print_result(result: BenchResult) {
    if let Some(connections) = result.connections {
        println!(
            "{:<4} {:>8.1} conn/s  {:>8.2} MiB/s  {:>8.2}s  {:>6} ok  {:>5} fail  p50 {:>7.2}ms  p95 {:>7.2}ms  p99 {:>7.2}ms  max {:>7.2}ms  {:>8.1} MiB  avg cpu {:>6.1}%  max cpu {:>6.1}%  samples {}",
            result.kind.name(),
            result.connections_per_second().unwrap_or_default(),
            result.mib_per_second(),
            result.elapsed.as_secs_f64(),
            connections.completed,
            connections.failed,
            millis(connections.p50),
            millis(connections.p95),
            millis(connections.p99),
            millis(connections.max),
            result.resources.max_rss_kib as f64 / 1024.0,
            result.resources.avg_cpu_percent,
            result.resources.max_cpu_percent,
            result.resources.samples,
        );
    } else {
        println!(
            "{:<4} {:>8.2} MiB/s  {:>8.2}s  {:>8.1} MiB  avg cpu {:>6.1}%  max cpu {:>6.1}%  samples {}",
            result.kind.name(),
            result.mib_per_second(),
            result.elapsed.as_secs_f64(),
            result.resources.max_rss_kib as f64 / 1024.0,
            result.resources.avg_cpu_percent,
            result.resources.max_cpu_percent,
            result.resources.samples,
        );
    }
}

fn print_comparison(results: &[BenchResult]) {
    if results.len() != 2 {
        return;
    }
    let zray = results
        .iter()
        .find(|result| result.kind == CandidateKind::Zray);
    let xray = results
        .iter()
        .find(|result| result.kind == CandidateKind::Xray);
    let (Some(zray), Some(xray)) = (zray, xray) else {
        return;
    };
    println!();
    println!(
        "throughput ratio zray/xray: {:.3}",
        zray.mib_per_second() / xray.mib_per_second()
    );
    println!(
        "rss ratio zray/xray: {:.3}",
        zray.resources.max_rss_kib as f64 / xray.resources.max_rss_kib.max(1) as f64
    );
    println!(
        "avg cpu ratio zray/xray: {:.3}",
        zray.resources.avg_cpu_percent / xray.resources.avg_cpu_percent.max(0.1)
    );
    if let (Some(zray_cps), Some(xray_cps)) =
        (zray.connections_per_second(), xray.connections_per_second())
    {
        println!(
            "conn/s ratio zray/xray: {:.3}",
            zray_cps / xray_cps.max(0.1)
        );
    }
}

fn percentile(latencies: &[Duration], percentile: usize) -> Duration {
    if latencies.is_empty() {
        return Duration::ZERO;
    }
    let index = ((latencies.len() - 1) * percentile).div_ceil(100);
    latencies[index]
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn print_help() {
    println!(
        "usage: cargo run --release --example bench_proxy -- [options]\n\
         \n\
         options:\n\
           --zray-bin PATH       zray binary, default target/release/zray\n\
           --xray-bin PATH       xray binary, default target/compat-bin/xray\n\
           --scenario NAME       freedom, vless, or reality; default reality\n\
           --mode NAME           bulk or connections; default bulk\n\
           --bytes N             measured bytes across all streams, default 268435456\n\
           --connections N       concurrent SOCKS streams, default 4\n\
           --requests N          connection-mode total requests, default 1000\n\
           --payload N           connection-mode bytes per request, default 1024\n\
           --chunk N             write chunk size, default 65536\n\
           --warmup N            warmup bytes before sampling, default 8388608\n\
           --sample-ms N         process sampling interval, default 200\n\
           --only zray|xray      run one candidate"
    );
}
