#!/usr/bin/env python3
"""Exercise the release client and server through TCP and UDP port forwards."""

import asyncio
import json
import os
import secrets
import socket
import struct
import sys
import tempfile
import time
import uuid
from contextlib import AsyncExitStack, ExitStack, asynccontextmanager
from pathlib import Path


HOST = "127.0.0.1"


async def tcp_echo(reader, writer):
    try:
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


class UdpEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        self.transport.sendto(data, peer)


def reserve_address(stack, kind):
    sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
    sock.bind((HOST, 0))
    return sock.getsockname()


def address(endpoint):
    return f"{endpoint[0]}:{endpoint[1]}"


def train_udp_burst(forward, sink):
    # One second of one-way, 1200-byte payloads at 700 Mbit/s. Keep several
    # datagrams in flight so QUIC sees queueing and batch processing.
    size = 1200
    pps = 700_000_000 // (size * 8)
    body = bytes([0xA5]) * (size - 4)
    seen = bytearray(pps)
    received = 0

    def collect():
        nonlocal received
        packet = sink.recv(size + 1)
        if len(packet) != size or packet[4:] != body:
            raise RuntimeError("High-rate UDP payload mismatch")
        seq, = struct.unpack_from("!I", packet)
        if seq >= pps or seen[seq]:
            raise RuntimeError(f"Unexpected high-rate UDP sequence {seq}")
        seen[seq] = 1
        received += 1

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.connect(forward)
        sink.setblocking(False)
        start = time.monotonic()
        for first in range(0, pps, 32):
            delay = start + first / pps - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            for seq in range(first, min(first + 32, pps)):
                sender.send(struct.pack("!I", seq) + body)
            try:
                while True:
                    collect()
            except BlockingIOError:
                pass
        sent_in = time.monotonic() - start
        sink.settimeout(0.5)
        try:
            while received < pps:
                collect()
        except TimeoutError:
            pass

    print(f"High-rate UDP: sent {pps} at {pps / sent_in:.0f} packets/s "
          f"({pps * size * 8 / sent_in / 1e6:.1f} Mbit/s), received {received}", flush=True)
    # Loss is expected under instrumentation. Reject an absent or nearly idle relay.
    if received < pps // 10:
        raise RuntimeError("Too few high-rate UDP datagrams reached the sink")


@asynccontextmanager
async def launch(binary, config, directory):
    config_path = directory / f"{binary.name}.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    env = os.environ.copy()
    pattern = env.get("LLVM_PROFILE_FILE")
    if pattern:
        raw = Path(pattern).parent / f"{binary.name}-%p.profraw"
        env["LLVM_PROFILE_FILE"] = str(raw)
    proc = await asyncio.create_subprocess_exec(binary, "-c", config_path, cwd=directory, env=env)
    try:
        yield proc
    finally:
        if proc.returncode is None:
            proc.terminate()  # Both binaries drain on SIGTERM and flush their profiles on exit.
        try:
            await asyncio.wait_for(proc.wait(), 20)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            raise
    if proc.returncode:
        raise RuntimeError(f"{binary.name} exited with {proc.returncode}")
    if pattern:
        output = raw.with_name(f"{binary.name}-{proc.pid}.profraw")
        print(f"{output.name}: {output.stat().st_size} bytes", flush=True)
        if output.stat().st_size == 0:
            raise RuntimeError(f"{binary.name} produced an empty profile")


async def train(bin_dir, directory):
    loop = asyncio.get_running_loop()
    async with AsyncExitStack() as stack:
        tcp = await stack.enter_async_context(await asyncio.start_server(tcp_echo, HOST, 0))
        udp, _ = await loop.create_datagram_endpoint(UdpEcho, local_addr=(HOST, 0))
        stack.callback(udp.close)
        sink = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sink.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        sink.bind((HOST, 0))
        with ExitStack() as ports:
            relay = reserve_address(ports, socket.SOCK_DGRAM)
            tcp_forward = reserve_address(ports, socket.SOCK_STREAM)
            udp_forward = reserve_address(ports, socket.SOCK_DGRAM)
            burst_forward = reserve_address(ports, socket.SOCK_DGRAM)

        user, password = str(uuid.uuid4()), secrets.token_hex(24)
        server = await stack.enter_async_context(launch(bin_dir / "tuic-server", {
            "server": address(relay), "users": {user: password}, "data_dir": str(directory),
            "tls": {"self_sign": True, "hostname": "localhost", "alpn": ["h3"]},
            "experimental": {"drop_loopback": False, "drop_private": False},
            "log_level": "warn",
        }, directory))
        client = await stack.enter_async_context(launch(bin_dir / "tuic-client", {
            "relay": {"server": address(relay), "uuid": user, "password": password,
                      "alpn": ["h3"], "sni": "localhost", "skip_cert_verify": True, "udp_relay_mode": "native"},
            "local": {"server": f"{HOST}:0", "max_packet_size": 65535,
                      "tcp_forward": [{"listen": address(tcp_forward), "remote": address(tcp.sockets[0].getsockname())}],
                      "udp_forward": [{"listen": address(udp_forward), "remote": address(udp.get_extra_info("sockname"))},
                                      {"listen": address(burst_forward), "remote": address(sink.getsockname())}]},
            "log_level": "warn",
        }, directory))

        async with asyncio.timeout(30):
            while True:
                if server.returncode is not None or client.returncode is not None:
                    raise RuntimeError("TUIC exited before its TCP forward was ready")
                try:
                    reader, writer = await asyncio.open_connection(*tcp_forward)
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(0.1)

        payload = bytes(range(256)) * 256
        try:
            for _ in range(64):
                writer.write(payload)
                await writer.drain()
                if await reader.readexactly(len(payload)) != payload:
                    raise RuntimeError("TCP echo mismatch")
        finally:
            writer.close()
            await writer.wait_closed()
        print("TCP verified: 64 x 65536 bytes", flush=True)

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.connect(udp_forward)
            for seq in range(120):
                size = (64, 1000, 1200)[seq % 3]
                packet = bytes([seq]) + payload[:size - 1]
                await loop.sock_sendall(sock, packet)
                try:
                    echoed = await asyncio.wait_for(loop.sock_recv(sock, 65535), 5)
                except TimeoutError as error:
                    raise RuntimeError(f"UDP echo timed out at datagram {seq} ({size} bytes)") from error
                if echoed != packet:
                    raise RuntimeError(f"UDP echo mismatch at datagram {seq}")
        print("UDP verified: 120 datagrams of 64, 1000 and 1200 bytes", flush=True)
        await asyncio.to_thread(train_udp_burst, burst_forward, sink)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="tuic-train-") as temp:
        asyncio.run(asyncio.wait_for(train(Path(sys.argv[1]).resolve(), Path(temp)), 120))
