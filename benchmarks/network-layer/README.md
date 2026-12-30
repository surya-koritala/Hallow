# Hallow on its own network layer

An experiment, off by default. Hallow reads and writes packets straight from the network card (AF_XDP, zero copy) with its own TCP, and Linux keeps everything else on the same card. The code is in [`crates/hnet`](../../crates/hnet).

The job: take syslog messages over TCP, mask email addresses, send the result over HTTP to another machine. Both machines are an AWS `c8in.4xlarge` with a 50 Gbps card. The program under test gets two cores (four threads). Every log has its own number, so lost, doubled and unmasked logs are found.

| Logs per second | 160 bytes | 1 KB |
| :--- | ---: | ---: |
| **Hallow, own network layer** | **16,049,524** | **4,551,746** |
| Hallow, network code of Linux | 9,494,544 | 3,087,207 |
| Vector 0.64.0 | 1,042,055 | 680,000 |

December 2026. The runs of our own network layer took 60 seconds, the others 20 to 30. No log was lost, doubled or unmasked. Three runs with 160 bytes gave 14.6, 16.0 and 16.2 million. At 1 KB the network card is nearly full: 5.05 million is all that fits, and our best short run reached 4.95 million. Vector ran with the settings in [`syslog-race`](../syslog-race).

With 1% of the packets to Hallow lost, it still took 4.0 million logs of 1 KB per second (Linux: 2.1 million). We also tested reloads, a normal stop, and a destination that is down, refuses, hangs or needs 200 ms for each answer. No log was lost.

## Run it

You need two Linux machines in one network, Rust, `ethtool`, and root on the first machine. So far it is only tested on AWS (ENA cards, kernel 6.18).

`hallow.sh` changes settings of the network card (MTU, queues, huge pages). Use machines that are only for tests. A restart puts everything back.

On the first machine, with the address of the second one:

```bash
curl -fsSL https://hallow.to/install.sh | sh
git clone --depth 1 https://github.com/surya-koritala/Hallow && cd Hallow
HALLOW=/usr/local/bin/hallow benchmarks/network-layer/hallow.sh enp39s0 SECOND_MACHINE
```

Or build it yourself with `cargo build --release --features own-net` and leave `HALLOW` out.

On the second machine, with the address of the first one and the size of a log:

```bash
benchmarks/network-layer/load.sh FIRST_MACHINE 160
benchmarks/network-layer/load.sh FIRST_MACHINE 1024
```

To compare with the network code of Linux, start the first machine with `LINUX=1 benchmarks/network-layer/hallow.sh enp39s0 SECOND_MACHINE`.

## Limits

- Only syslog over TCP without TLS comes in this way, and only plain `http://` to an IPv4 address goes out this way. Everything else uses Linux.
- It needs Linux, root, an MTU of at most 3498, and at most half of the queues of the card.
- Hallow itself still forbids `unsafe` code. The network layer is its own crate, because talking to the card needs it.
