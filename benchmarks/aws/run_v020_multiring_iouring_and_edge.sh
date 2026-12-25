#!/usr/bin/env bash
# Reproducible AWS EC2 Head-to-Head Linux io_uring vs Tokio Kernel Shootout
# Provisioning: 2x c7g.2xlarge (Graviton3 ARM64, Amazon Linux 2023, kernel 6.18, 12.5 Gbps VPC)
#
# Workloads (LOADGEN -> SUT across VPC):
#   1. Syslog TCP  (1,000,000 RFC 5424 frames across 16 TCP connections)
#   2. Syslog UDP  (1,000,000 RFC 5424 datagrams)
#   3. StatsD TCP  (1,000,000 counter/gauge lines across 16 TCP connections)
#   4. NetFlow UDP (500,000 binary NetFlow v5 flow packets)
#
# For every workload, compares:
#   - hallow-tokio   (default release build, [io_uring] enabled = false)
#   - hallow-iouring (--features io-uring release build, [io_uring] enabled = true,
#                     ring_entries = 1024, fixed_buffer_count = 256, fixed_buffer_bytes = 65536,
#                     LimitMEMLOCK=infinity for genuine kernel IORING_REGISTER_BUFFERS)
#
# Usage:
#   AWS_PROFILE=default AWS_REGION=us-east-2 ./benchmarks/aws/run_v020_multiring_iouring_and_edge.sh
#
# Strictly tears down ALL temporary AWS resources (EC2, SG, KeyPair) and temp files on EXIT,
# and verifies 0 remaining instances via aws ec2 describe-instances.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
RUN_ID="$(date +%s)"
BASE_OUT_DIR="${BASE_OUT_DIR:-/tmp/hallow-v020-iouring}"
OUT_DIR="${OUT_DIR:-${BASE_OUT_DIR}/run-${RUN_ID}}"
mkdir -p "$OUT_DIR"

SYSLOG_TCP_EVENTS="${SYSLOG_TCP_EVENTS:-1000000}"
SYSLOG_UDP_EVENTS="${SYSLOG_UDP_EVENTS:-1000000}"
STATSD_TCP_EVENTS="${STATSD_TCP_EVENTS:-1000000}"
NETFLOW_UDP_EVENTS="${NETFLOW_UDP_EVENTS:-500000}"
TCP_CONNS="${TCP_CONNS:-16}"
UDP_THREADS="${UDP_THREADS:-4}"
RMEM_MAX="${RMEM_MAX:-16777216}"
RING_ENTRIES="${RING_ENTRIES:-1024}"
FIXED_BUFFER_COUNT="${FIXED_BUFFER_COUNT:-256}"
UDP_INFLIGHT="${UDP_INFLIGHT:-32}"

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

KEY_NAME="hallow-v020-uring-${RUN_ID}"
KEY_FILE="/tmp/${KEY_NAME}.pem"
SG_NAME="hallow-v020-uring-sg-${RUN_ID}"
SRC_TAR="/tmp/hallow-v020-uring-${RUN_ID}.tar.gz"

SUT_ID=""
LG_ID=""
SG_ID=""
CREATED_KEY=0

cleanup() {
  local rc=$?
  echo ""
  echo "==> [CLEANUP] Tearing down ALL temporary AWS resources for RunId=${RUN_ID} (exit=${rc})..."
  local ids=()
  [ -n "$SUT_ID" ] && ids+=("$SUT_ID")
  [ -n "$LG_ID" ] && ids+=("$LG_ID")
  if [ "${#ids[@]}" -gt 0 ]; then
    aws_cmd ec2 terminate-instances --instance-ids "${ids[@]}" >/dev/null 2>&1 || true
    echo "    Waiting for EC2 instances (${ids[*]}) to terminate..."
    aws_cmd ec2 wait instance-terminated --instance-ids "${ids[@]}" >/dev/null 2>&1 || true
  fi
  if [ -n "$SG_ID" ]; then
    for _ in $(seq 1 6); do
      if aws_cmd ec2 delete-security-group --group-id "$SG_ID" >/dev/null 2>&1; then
        break
      fi
      sleep 3
    done
  fi
  if [ "$CREATED_KEY" -eq 1 ]; then
    aws_cmd ec2 delete-key-pair --key-name "$KEY_NAME" >/dev/null 2>&1 || true
  fi
  rm -f "$KEY_FILE" "${KEY_FILE}.pub" "$SRC_TAR"

  local rem_run rem_all
  rem_run="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text 2>/dev/null || true)"
  rem_all="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:Project,Values=Hallow" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text 2>/dev/null || true)"
  local rem_run_count rem_all_count
  rem_run_count="$(printf '%s\n' "$rem_run" | awk 'NF{c++} END{print c+0}')"
  rem_all_count="$(printf '%s\n' "$rem_all" | awk 'NF{c++} END{print c+0}')"
  echo "==> [CLEANUP] Post-cleanup describe-instances check: RunId=${RUN_ID} remaining=${rem_run_count} | Project=Hallow remaining=${rem_all_count}"
  if [ "$rem_run_count" -ne 0 ]; then
    echo "WARNING: Lingering instances detected for RunId=${RUN_ID}: ${rem_run}" >&2
  fi
  exit "$rc"
}
trap cleanup EXIT

echo "==> [1/6] Resolving VPC, subnet, AL2023 ARM64 AMI, and caller IP"
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"
echo "    Region=${AWS_REGION} VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID} Type=${INSTANCE_TYPE} OutDir=${OUT_DIR}"

echo "==> [2/6] Creating ephemeral SSH key & locked-down Security Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group \
  --group-name "$SG_NAME" \
  --description "Temp Hallow io_uring vs Tokio shootout SG ${RUN_ID}" \
  --vpc-id "$VPC_ID" \
  --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol udp --port 0-65535 --source-group "$SG_ID" >/dev/null

echo "==> [3/6] Launching 2x ${INSTANCE_TYPE} (SUT + LOADGEN) in same subnet"
SUT_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":32,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v020-sut-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

LG_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":20,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v020-lg-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

echo "    SUT=${SUT_ID} | LOADGEN=${LG_ID} — waiting for running..."
aws_cmd ec2 wait instance-running --instance-ids "$SUT_ID" "$LG_ID"

SUT_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$SUT_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
SUT_PRIV="$(aws_cmd ec2 describe-instances --instance-ids "$SUT_ID" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"
LG_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=30 -o ServerAliveCountMax=10 -i $KEY_FILE"

wait_ssh() {
  local host="$1"
  for _ in $(seq 1 60); do
    if ssh -n $SSH_OPTS "ec2-user@${host}" "true" 2>/dev/null; then return 0; fi
    sleep 2
  done
  echo "ERROR: SSH timeout waiting for ${host}" >&2
  exit 1
}

echo "==> [4/6] Waiting for SSH, uploading source to SUT, and compiling LOADGEN + SUT binaries in parallel"
wait_ssh "$SUT_PUB"
wait_ssh "$LG_PUB"

COPYFILE_DISABLE=1 tar \
  --exclude='./target' \
  --exclude='./fuzz/target' \
  --exclude='./fuzz/corpus' \
  --exclude='./fuzz/artifacts' \
  --exclude='./ui/node_modules' \
  --exclude='./benchmarks/results' \
  --exclude='./.git' \
  -czf "$SRC_TAR" .
scp $SSH_OPTS -q "$SRC_TAR" "ec2-user@${SUT_PUB}:/tmp/hallow-src.tar.gz"

# Build ultra-fast compiled C multi-threaded load generator on LOADGEN in parallel with SUT Rust build
ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash <<'REMOTE_LG_BUILD' > "${OUT_DIR}/loadgen-build.log" 2>&1 &
set -euo pipefail
sudo dnf install -y -q gcc make >/dev/null
sudo sysctl -w net.core.wmem_max=16777216 net.core.wmem_default=4194304 net.core.netdev_max_backlog=16384 >/dev/null

cat > "$HOME/loadgen.c" <<'EOF'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef enum {
    MODE_SYSLOG_TCP = 0,
    MODE_SYSLOG_UDP = 1,
    MODE_STATSD_TCP = 2,
    MODE_NETFLOW_UDP = 3
} mode_t_bench;

typedef struct {
    int tid;
    mode_t_bench mode;
    struct sockaddr_in dst;
    uint64_t count;
    uint64_t sent;
    uint64_t bytes;
    uint64_t errors;
    double *lat_us;
    size_t lat_len;
    size_t lat_cap;
} worker_arg_t;

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void lat_push(worker_arg_t *w, double us) {
    if (w->lat_len == w->lat_cap) {
        size_t ncap = w->lat_cap ? w->lat_cap * 2 : 4096;
        double *nb = realloc(w->lat_us, ncap * sizeof(double));
        if (!nb) return;
        w->lat_us = nb;
        w->lat_cap = ncap;
    }
    w->lat_us[w->lat_len++] = us;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static int send_all_tcp(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static void build_netflow_v5_pkt(uint8_t pkt[72], uint32_t seq, int tid) {
    memset(pkt, 0, 72);
    // Header (24 bytes): version=5, count=1, sys_uptime, unix_secs, unix_nsecs, flow_seq
    pkt[0] = 0x00; pkt[1] = 0x05;
    pkt[2] = 0x00; pkt[3] = 0x01;
    uint32_t uptime = htonl(100000 + seq);
    uint32_t secs = htonl(1766649600U);
    uint32_t fseq = htonl(seq);
    memcpy(pkt + 4, &uptime, 4);
    memcpy(pkt + 8, &secs, 4);
    memcpy(pkt + 16, &fseq, 4);

    // 48-byte Flow Record starting at offset 24
    uint8_t *r = pkt + 24;
    r[0] = 10; r[1] = (uint8_t)(tid & 0xff); r[2] = (uint8_t)((seq >> 8) & 0xff); r[3] = (uint8_t)(seq & 0xff);
    r[4] = 10; r[5] = 200; r[6] = (uint8_t)((seq >> 8) & 0xff); r[7] = (uint8_t)((seq + 1) & 0xff);
    uint32_t pkts = htonl(10);
    uint32_t octs = htonl(1500);
    uint16_t sport = htons((uint16_t)(20000 + (seq % 40000)));
    uint16_t dport = htons(443);
    memcpy(r + 16, &pkts, 4);
    memcpy(r + 20, &octs, 4);
    memcpy(r + 32, &sport, 2);
    memcpy(r + 34, &dport, 2);
    r[37] = 0x18; // PSH|ACK
    r[38] = 6;    // TCP
}

static void *worker_fn(void *arg) {
    worker_arg_t *w = (worker_arg_t *)arg;

    if (w->mode == MODE_SYSLOG_TCP || w->mode == MODE_STATSD_TCP) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { w->errors++; return NULL; }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        int sndbuf = 4 * 1024 * 1024;
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        if (connect(fd, (struct sockaddr *)&w->dst, sizeof(w->dst)) != 0) {
            w->errors++;
            close(fd);
            return NULL;
        }

        const size_t BUF_CAP = 65536;
        uint8_t *buf = malloc(BUF_CAP);
        if (!buf) { w->errors++; close(fd); return NULL; }
        size_t pos = 0;
        char line[256];

        for (uint64_t i = 0; i < w->count; i++) {
            int n;
            uint32_t seq = (uint32_t)(w->tid * 1000000 + i);
            if (w->mode == MODE_SYSLOG_TCP) {
                n = snprintf(line, sizeof(line),
                    "<134>1 2026-12-25T08:00:00.000Z web-%02d checkout %d ID%08u - order_processed id=%u status=ok latency_ms=12\n",
                    (w->tid % 16) + 1, 1000 + w->tid, seq, seq);
            } else {
                if ((i & 1) == 0) {
                    n = snprintf(line, sizeof(line),
                        "http.requests.total:1|c|#service:checkout,env:prod,conn:%d\n",
                        w->tid);
                } else {
                    n = snprintf(line, sizeof(line),
                        "cpu.latency.ms:%u|g|#service:checkout,env:prod,conn:%d\n",
                        (unsigned)(10 + (i % 500)), w->tid);
                }
            }
            if (n <= 0) continue;
            if (pos + (size_t)n > BUF_CAP) {
                uint64_t t0 = now_ns();
                if (send_all_tcp(fd, buf, pos) != 0) {
                    w->errors++;
                    break;
                }
                uint64_t t1 = now_ns();
                lat_push(w, (double)(t1 - t0) / 1000.0);
                w->bytes += pos;
                pos = 0;
            }
            memcpy(buf + pos, line, (size_t)n);
            pos += (size_t)n;
            w->sent++;
        }
        if (pos > 0 && w->errors == 0) {
            uint64_t t0 = now_ns();
            if (send_all_tcp(fd, buf, pos) != 0) {
                w->errors++;
            } else {
                uint64_t t1 = now_ns();
                lat_push(w, (double)(t1 - t0) / 1000.0);
                w->bytes += pos;
            }
        }
        shutdown(fd, SHUT_WR);
        // Wait for peer FIN so all bytes are read cleanly (bounded by 10s safety timeout)
        struct timeval rtv = {10, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
        char drain[64];
        while (recv(fd, drain, sizeof(drain), 0) > 0) {}
        close(fd);
        free(buf);
        return NULL;
    }

    // UDP modes using sendmmsg in batches of 32
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { w->errors++; return NULL; }
    int sndbuf = 8 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    if (connect(fd, (struct sockaddr *)&w->dst, sizeof(w->dst)) != 0) {
        w->errors++;
        close(fd);
        return NULL;
    }

    enum { BATCH = 32 };
    uint8_t pkts[BATCH][160];
    struct iovec iovs[BATCH];
    struct mmsghdr msgs[BATCH];
    memset(msgs, 0, sizeof(msgs));

    uint64_t rem = w->count;
    uint64_t idx = 0;
    while (rem > 0) {
        unsigned int nbatch = (rem >= BATCH) ? BATCH : (unsigned int)rem;
        size_t batch_bytes = 0;
        for (unsigned int k = 0; k < nbatch; k++) {
            uint32_t seq = (uint32_t)(w->tid * 1000000 + idx + k);
            size_t plen = 0;
            if (w->mode == MODE_SYSLOG_UDP) {
                int n = snprintf((char *)pkts[k], sizeof(pkts[k]),
                    "<134>1 2026-12-25T08:00:00.000Z web-%02d checkout %d ID%08u - order_processed id=%u status=ok latency_ms=12",
                    (w->tid % 16) + 1, 1000 + w->tid, seq, seq);
                plen = (n > 0) ? (size_t)n : 0;
            } else {
                build_netflow_v5_pkt(pkts[k], seq, w->tid);
                plen = 72;
            }
            iovs[k].iov_base = pkts[k];
            iovs[k].iov_len = plen;
            msgs[k].msg_hdr.msg_iov = &iovs[k];
            msgs[k].msg_hdr.msg_iovlen = 1;
            msgs[k].msg_hdr.msg_name = NULL;
            msgs[k].msg_hdr.msg_namelen = 0;
            batch_bytes += plen;
        }
        uint64_t t0 = now_ns();
        unsigned int off = 0;
        while (off < nbatch) {
            int sent = sendmmsg(fd, &msgs[off], nbatch - off, 0);
            if (sent < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == ENOBUFS) {
                    struct timespec sl = {0, 50000};
                    nanosleep(&sl, NULL);
                    continue;
                }
                w->errors++;
                break;
            }
            off += (unsigned int)sent;
        }
        uint64_t t1 = now_ns();
        lat_push(w, (double)(t1 - t0) / 1000.0);
        w->sent += off;
        w->bytes += batch_bytes;
        idx += nbatch;
        rem -= nbatch;
    }

    close(fd);
    return NULL;
}

static int fetch_metric_u64(const char *host, int port, const char *key, uint64_t *out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) { close(fd); return -1; }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(fd); return -1; }

    const char *req = "GET /metrics HTTP/1.1\r\nHost: sut\r\nConnection: close\r\n\r\n";
    if (send_all_tcp(fd, (const uint8_t *)req, strlen(req)) != 0) { close(fd); return -1; }

    size_t cap = 65536, len = 0;
    char *resp = malloc(cap);
    if (!resp) { close(fd); return -1; }
    for (;;) {
        if (len + 4096 >= cap) {
            cap *= 2;
            char *nr = realloc(resp, cap);
            if (!nr) { free(resp); close(fd); return -1; }
            resp = nr;
        }
        ssize_t n = recv(fd, resp + len, cap - len - 1, 0);
        if (n <= 0) break;
        len += (size_t)n;
    }
    resp[len] = '\0';
    close(fd);

    size_t klen = strlen(key);
    char *p = resp;
    int found = 0;
    while ((p = strstr(p, key)) != NULL) {
        if (p == resp || p[-1] == '\n') {
            char *vp = p + klen;
            while (*vp == ' ' || *vp == '\t') vp++;
            char *endp = NULL;
            unsigned long long v = strtoull(vp, &endp, 10);
            if (endp != vp) {
                *out = (uint64_t)v;
                found = 1;
                break;
            }
        }
        p += klen;
    }
    free(resp);
    return found ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 8) {
        fprintf(stderr, "Usage: %s <mode> <host> <port> <events> <threads> <metrics_port> <metric_key>\n", argv[0]);
        return 2;
    }
    const char *mode_s = argv[1];
    const char *host = argv[2];
    int port = atoi(argv[3]);
    uint64_t total_events = strtoull(argv[4], NULL, 10);
    int threads = atoi(argv[5]);
    int metrics_port = atoi(argv[6]);
    const char *metric_key = argv[7];

    mode_t_bench mode;
    int is_udp = 0;
    if (strcmp(mode_s, "syslog-tcp") == 0) mode = MODE_SYSLOG_TCP;
    else if (strcmp(mode_s, "syslog-udp") == 0) { mode = MODE_SYSLOG_UDP; is_udp = 1; }
    else if (strcmp(mode_s, "statsd-tcp") == 0) mode = MODE_STATSD_TCP;
    else if (strcmp(mode_s, "netflow-udp") == 0) { mode = MODE_NETFLOW_UDP; is_udp = 1; }
    else { fprintf(stderr, "Unknown mode: %s\n", mode_s); return 2; }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &dst.sin_addr) != 1) {
        fprintf(stderr, "Invalid IP: %s\n", host);
        return 2;
    }

    worker_arg_t *args = calloc((size_t)threads, sizeof(worker_arg_t));
    pthread_t *tids = calloc((size_t)threads, sizeof(pthread_t));
    uint64_t base = total_events / (uint64_t)threads;
    uint64_t rem = total_events % (uint64_t)threads;

    uint64_t t0 = now_ns();
    for (int i = 0; i < threads; i++) {
        args[i].tid = i;
        args[i].mode = mode;
        args[i].dst = dst;
        args[i].count = base + ((uint64_t)i < rem ? 1 : 0);
        pthread_create(&tids[i], NULL, worker_fn, &args[i]);
    }
    for (int i = 0; i < threads; i++) {
        pthread_join(tids[i], NULL);
    }
    uint64_t t_send = now_ns();

    // Poll SUT /metrics every 5ms until all expected events are ingested (TCP)
    // or ingestion settles for 600ms (UDP).
    uint64_t ingested = 0;
    uint64_t last_val = 0;
    uint64_t t_last_progress = t_send;
    uint64_t t_last_change = t_send;
    uint64_t settle_ns = is_udp ? 600000000ULL : 3000000000ULL;
    uint64_t max_wait_ns = is_udp ? 15000000000ULL : 30000000000ULL;

    for (;;) {
        uint64_t cur = 0;
        uint64_t t_poll = now_ns();
        if (fetch_metric_u64(host, metrics_port, metric_key, &cur) == 0) {
            if (cur > last_val) {
                last_val = cur;
                t_last_progress = t_poll;
                t_last_change = t_poll;
            }
            ingested = cur;
            if (cur >= total_events) {
                t_last_progress = t_poll;
                break;
            }
        }
        if (t_poll - t_last_change >= settle_ns) break;
        if (t_poll - t_send >= max_wait_ns) break;
        struct timespec sl = {0, 5000000}; // 5ms
        nanosleep(&sl, NULL);
    }

    uint64_t total_sent = 0, total_bytes = 0, total_errs = 0;
    size_t total_lats = 0;
    for (int i = 0; i < threads; i++) {
        total_sent += args[i].sent;
        total_bytes += args[i].bytes;
        total_errs += args[i].errors;
        total_lats += args[i].lat_len;
    }
    double *all_lats = malloc((total_lats ? total_lats : 1) * sizeof(double));
    size_t pos = 0;
    for (int i = 0; i < threads; i++) {
        if (args[i].lat_len > 0) {
            memcpy(all_lats + pos, args[i].lat_us, args[i].lat_len * sizeof(double));
            pos += args[i].lat_len;
        }
        free(args[i].lat_us);
    }
    double p50_us = 0.0, p99_us = 0.0;
    if (pos > 0) {
        qsort(all_lats, pos, sizeof(double), cmp_double);
        p50_us = all_lats[(pos * 50) / 100];
        size_t idx99 = (pos * 99) / 100;
        if (idx99 >= pos) idx99 = pos - 1;
        p99_us = all_lats[idx99];
    }
    free(all_lats);
    free(args);
    free(tids);

    double send_s = (double)(t_send - t0) / 1e9;
    double ingest_s = (double)(t_last_progress - t0) / 1e9;
    if (ingest_s < 1e-6) ingest_s = 1e-6;
    double ev_per_sec = (double)ingested / ingest_s;
    double drop_pct = (total_sent > 0 && total_sent >= ingested)
        ? ((double)(total_sent - ingested) * 100.0 / (double)total_sent)
        : 0.0;

    printf("SENT=%" PRIu64 "\n", total_sent);
    printf("INGESTED=%" PRIu64 "\n", ingested);
    printf("BYTES=%" PRIu64 "\n", total_bytes);
    printf("SEND_ERRORS=%" PRIu64 "\n", total_errs);
    printf("DROP_PCT=%.3f\n", drop_pct);
    printf("SEND_S=%.4f\n", send_s);
    printf("INGEST_S=%.4f\n", ingest_s);
    printf("EV_PER_SEC=%.1f\n", ev_per_sec);
    printf("BATCH_P50_US=%.1f\n", p50_us);
    printf("BATCH_P99_US=%.1f\n", p99_us);
    return 0;
}
EOF

gcc -O3 -pthread -Wall -Wextra -o "$HOME/loadgen" "$HOME/loadgen.c"
echo "LOADGEN_BUILD_OK"
echo "LG_UNAME=$(uname -a)"
REMOTE_LG_BUILD
LG_BUILD_PID=$!

# Build BOTH Hallow release binaries on SUT (default tokio + --features io-uring)
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$RMEM_MAX" "$RING_ENTRIES" "$FIXED_BUFFER_COUNT" "$UDP_INFLIGHT" <<'REMOTE_SUT_BUILD' | tee "${OUT_DIR}/sut-build.log"
set -euo pipefail
RMEM_MAX="$1"
RING_ENTRIES="$2"
FIXED_BUFFER_COUNT="$3"
UDP_INFLIGHT="$4"
sudo dnf install -y -q gcc gcc-c++ make perl-FindBin perl-IPC-Cmd tar gzip python3 >/dev/null
sudo sysctl -w \
  net.core.rmem_max="${RMEM_MAX}" \
  net.core.rmem_default=4194304 \
  net.core.wmem_max=16777216 \
  net.core.netdev_max_backlog=32768 \
  net.core.somaxconn=4096 >/dev/null

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 -q
fi
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow-src" "$HOME/bin" "$HOME/configs"
tar -xzf /tmp/hallow-src.tar.gz -C "$HOME/hallow-src"
cd "$HOME/hallow-src"

echo "--- Building hallow-tokio (default release) ---"
cargo build --release --bin hallow --quiet
cp target/release/hallow "$HOME/bin/hallow-tokio"
chmod +x "$HOME/bin/hallow-tokio"

echo "--- Building hallow-iouring (--features io-uring release) ---"
cargo build --release --features io-uring --bin hallow --quiet
cp target/release/hallow "$HOME/bin/hallow-iouring"
chmod +x "$HOME/bin/hallow-iouring"

TOKIO_VER="$("$HOME/bin/hallow-tokio" version)"
URING_VER="$("$HOME/bin/hallow-iouring" version)"
echo "TOKIO_VERSION=${TOKIO_VER}"
echo "URING_VERSION=${URING_VER}"
echo "$TOKIO_VER" | grep -q "transport=tokio" || { echo "ERROR: hallow-tokio did not report transport=tokio" >&2; exit 1; }
echo "$URING_VER" | grep -q "transport=io_uring" || { echo "ERROR: hallow-iouring did not report transport=io_uring" >&2; exit 1; }

# Generate identical paired TOML configs for all 4 workloads
write_cfg() {
  local path="$1"
  local uring_enabled="$2"
  local source_block="$3"
  cat > "$path" <<EOF
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = 8
reuse_port = true
ingest_queue_capacity = 262144
max_ingest_queue_bytes = "256MiB"

[arena]
max_trace_mem = "64MiB"

[hot_export]
enabled = false

[cold_tap]
enabled = false

[logs]
enabled = false

[cardinality]
enabled = false

[destinations]
enabled = false

[io_uring]
enabled = ${uring_enabled}
ring_entries = ${RING_ENTRIES}
fixed_buffer_count = ${FIXED_BUFFER_COUNT}
fixed_buffer_bytes = 65536
sqpoll = false
max_line_bytes = 65536
ring_workers = 8
udp_inflight = ${UDP_INFLIGHT}
pin_ring_cores = true

${source_block}
EOF
}

SYSLOG_TCP_BLK='[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "0.0.0.0:6514"
max_line_bytes = 65536
default_service = "syslog"
batch_max_records = 512
flush_interval_ms = 10
reuse_port = true'

SYSLOG_UDP_BLK='[sources.syslog]
enabled = true
udp_addr = "0.0.0.0:5140"
tcp_addr = ""
max_line_bytes = 65536
default_service = "syslog"
batch_max_records = 512
flush_interval_ms = 10
reuse_port = true'

STATSD_TCP_BLK='[sources.statsd]
enabled = true
udp_addr = ""
tcp_addr = "0.0.0.0:8125"
default_service = "statsd"
batch_max_metrics = 512
flush_interval_ms = 10
reuse_port = true'

NETFLOW_UDP_BLK='[sources.netflow]
enabled = true
udp_addr = "0.0.0.0:2055"
default_service = "netflow"
reuse_port = true'

write_cfg "$HOME/configs/syslog_tcp_tokio.toml"    "false" "$SYSLOG_TCP_BLK"
write_cfg "$HOME/configs/syslog_tcp_iouring.toml"  "true"  "$SYSLOG_TCP_BLK"
write_cfg "$HOME/configs/syslog_udp_tokio.toml"    "false" "$SYSLOG_UDP_BLK"
write_cfg "$HOME/configs/syslog_udp_iouring.toml"  "true"  "$SYSLOG_UDP_BLK"
write_cfg "$HOME/configs/statsd_tcp_tokio.toml"    "false" "$STATSD_TCP_BLK"
write_cfg "$HOME/configs/statsd_tcp_iouring.toml"  "true"  "$STATSD_TCP_BLK"
write_cfg "$HOME/configs/netflow_udp_tokio.toml"   "false" "$NETFLOW_UDP_BLK"
write_cfg "$HOME/configs/netflow_udp_iouring.toml" "true"  "$NETFLOW_UDP_BLK"

for f in "$HOME/configs/"*_tokio.toml; do
  "$HOME/bin/hallow-tokio" validate -c "$f" >/dev/null
done
for f in "$HOME/configs/"*_iouring.toml; do
  "$HOME/bin/hallow-iouring" validate -c "$f" >/dev/null
done

echo "--- Running Linux --features io-uring differential tests on real kernel $(uname -r) ---"
(cd "$HOME/hallow-src" && sudo systemd-run --wait --pipe --quiet -p User=ec2-user -p LimitMEMLOCK=infinity -p WorkingDirectory="$HOME/hallow-src" -E "PATH=$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin" "$HOME/.cargo/bin/cargo" test --lib --features io-uring io_uring_transport)
echo "LINUX_IO_URING_TESTS_PASS"

echo "--- Preflight doctor check with LimitMEMLOCK=infinity ---"
sudo systemd-run --wait --pipe --quiet \
  -p LimitMEMLOCK=infinity -p LimitNOFILE=65536 \
  "$HOME/bin/hallow-iouring" doctor -c "$HOME/configs/syslog_tcp_iouring.toml" || true

echo "SUT_UNAME=$(uname -a)"
echo "SUT_KERNEL=$(uname -r)"
echo "SUT_CPU=$(lscpu | awk -F: '/^[[:space:]]*(Model name|CPU\(s\)):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "SUT_RMEM_MAX=$(sysctl -n net.core.rmem_max)"
echo "SUT_TOKIO_BYTES=$(stat -c%s "$HOME/bin/hallow-tokio")"
echo "SUT_URING_BYTES=$(stat -c%s "$HOME/bin/hallow-iouring")"
echo "SUT_BUILD_OK"
REMOTE_SUT_BUILD

wait "$LG_BUILD_PID"
cat "${OUT_DIR}/loadgen-build.log"

RESULTS_TSV="${OUT_DIR}/results.tsv"
printf "workload\tbackend\tproto\tsent\tingested\tdrop_pct\tsend_s\tingest_s\tev_per_sec\tbatch_p50_us\tbatch_p99_us\tuser_s\tsys_s\ttotal_cpu_s\tproc_user_s\tproc_sys_s\tpeak_rss_mib\tcg_mem_peak_mib\ttransport_backend\tfixed_buf_reuses\ttransport_ops\tbackpressure_drops\trcvbuf_err_delta\n" > "$RESULTS_TSV"

run_case() {
  local workload="$1"    # syslog_tcp | syslog_udp | statsd_tcp | netflow_udp
  local backend="$2"     # tokio | iouring
  local mode="$3"        # syslog-tcp | syslog-udp | statsd-tcp | netflow-udp
  local proto="$4"       # tcp | udp
  local port="$5"
  local events="$6"
  local threads="$7"
  local metric_key="$8"

  local case_id="${workload}_${backend}"
  local unit="hallow-v020-${workload//_/-}-${backend}"
  local bin_path="/home/ec2-user/bin/hallow-${backend}"
  local cfg_path="/home/ec2-user/configs/${workload}_${backend}.toml"

  echo ""
  echo ">>> CASE: ${case_id} (mode=${mode}, port=${port}, events=${events}, threads=${threads})"

  # 1. Start fresh SUT unit with LimitMEMLOCK=infinity and capture pre-load baseline
  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$unit" "$bin_path" "$cfg_path" "$proto" "$port" <<'REMOTE_START' > "${OUT_DIR}/${case_id}.start.txt"
set -euo pipefail
UNIT="$1"; BIN="$2"; CFG="$3"; PROTO="$4"; PORT="$5"
sudo systemctl stop "${UNIT}.service" >/dev/null 2>&1 || true
sudo systemctl reset-failed "${UNIT}.service" >/dev/null 2>&1 || true
sudo pkill -9 -x hallow-tokio >/dev/null 2>&1 || true
sudo pkill -9 -x hallow-iouring >/dev/null 2>&1 || true
sleep 0.5

sudo systemd-run --unit="${UNIT}" --quiet \
  -p LimitMEMLOCK=infinity \
  -p LimitNOFILE=65536 \
  -p MemoryMax=4G \
  -p MemorySwapMax=0 \
  -p CPUAccounting=yes \
  -p MemoryAccounting=yes \
  -p WorkingDirectory=/home/ec2-user \
  "${BIN}" run -c "${CFG}"

READY=0
for _ in $(seq 1 80); do
  if curl -sf http://127.0.0.1:9090/readyz >/dev/null 2>&1; then
    if [ "$PROTO" = "tcp" ] && ss -ltn | grep -q ":${PORT} "; then
      READY=1; break
    elif [ "$PROTO" = "udp" ] && ss -lun | grep -q ":${PORT} "; then
      READY=1; break
    fi
  fi
  sleep 0.1
done
if [ "$READY" -ne 1 ]; then
  echo "ERROR: ${UNIT} failed to become ready on ${PROTO}:${PORT}" >&2
  journalctl -u "${UNIT}" --no-pager -n 40 >&2 || true
  exit 1
fi

PID="$(systemctl show -p MainPID --value "${UNIT}.service")"
CG="$(systemctl show -p ControlGroup --value "${UNIT}.service")"
CLK_TCK="$(getconf CLK_TCK)"
MEMLOCK_LINE="$(grep 'Max locked memory' "/proc/${PID}/limits" || true)"
PROC_STAT="$(awk -F')' '{split($2,a," "); print a[12], a[13]}' "/proc/${PID}/stat")"
CG_USER_US="$(awk '/^user_usec/{print $2}' "/sys/fs/cgroup${CG}/cpu.stat" 2>/dev/null || echo 0)"
CG_SYS_US="$(awk '/^system_usec/{print $2}' "/sys/fs/cgroup${CG}/cpu.stat" 2>/dev/null || echo 0)"
CG_USAGE_US="$(awk '/^usage_usec/{print $2}' "/sys/fs/cgroup${CG}/cpu.stat" 2>/dev/null || echo 0)"
UDP_RCV_ERR="$(awk '/^Udp:/{if(n++==1) print $6}' /proc/net/snmp 2>/dev/null || echo 0)"

echo "PID=${PID}"
echo "CG=${CG}"
echo "CLK_TCK=${CLK_TCK}"
echo "MEMLOCK=${MEMLOCK_LINE}"
echo "PRE_UTIME=$(echo "$PROC_STAT" | awk '{print $1}')"
echo "PRE_STIME=$(echo "$PROC_STAT" | awk '{print $2}')"
echo "PRE_CG_USER_US=${CG_USER_US}"
echo "PRE_CG_SYS_US=${CG_SYS_US}"
echo "PRE_CG_USAGE_US=${CG_USAGE_US}"
echo "PRE_UDP_RCV_ERR=${UDP_RCV_ERR}"
REMOTE_START

  # 2. Fire compiled C load generator across VPC from LOADGEN -> SUT
  ssh $SSH_OPTS "ec2-user@${LG_PUB}" \
    "/home/ec2-user/loadgen '${mode}' '${SUT_PRIV}' '${port}' '${events}' '${threads}' 9090 '${metric_key}'" \
    | tee "${OUT_DIR}/${case_id}.load.txt"

  # 3. Capture post-load CPU, RSS, /proc/net/snmp, and full /metrics before stopping unit
  local pid cg clk_tck pre_u pre_s pre_cgu pre_cgs pre_cgt pre_udp_err
  pid="$(awk -F= '/^PID=/{print $2}' "${OUT_DIR}/${case_id}.start.txt")"
  cg="$(awk -F= '/^CG=/{print $2}' "${OUT_DIR}/${case_id}.start.txt")"
  clk_tck="$(awk -F= '/^CLK_TCK=/{print $2}' "${OUT_DIR}/${case_id}.start.txt")"
  pre_u="$(awk -F= '/^PRE_UTIME=/{print $2}' "${OUT_DIR}/${case_id}.start.txt")"
  pre_s="$(awk -F= '/^PRE_STIME=/{print $2}' "${OUT_DIR}/${case_id}.start.txt")"
  pre_cgu="$(awk -F= '/^PRE_CG_USER_US=/{print $2}' "${OUT_DIR}/${case_id}.start.txt")"
  pre_cgs="$(awk -F= '/^PRE_CG_SYS_US=/{print $2}' "${OUT_DIR}/${case_id}.start.txt")"
  pre_cgt="$(awk -F= '/^PRE_CG_USAGE_US=/{print $2}' "${OUT_DIR}/${case_id}.start.txt")"
  pre_udp_err="$(awk -F= '/^PRE_UDP_RCV_ERR=/{print $2}' "${OUT_DIR}/${case_id}.start.txt")"

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$unit" "$pid" "$cg" <<'REMOTE_STOP' > "${OUT_DIR}/${case_id}.metrics.txt"
set -euo pipefail
UNIT="$1"; PID="$2"; CG="$3"
echo "=== PROMETHEUS_METRICS ==="
curl -sf http://127.0.0.1:9090/metrics
echo "=== PROC_POST ==="
PROC_STAT="$(awk -F')' '{split($2,a," "); print a[12], a[13]}' "/proc/${PID}/stat")"
echo "POST_UTIME=$(echo "$PROC_STAT" | awk '{print $1}')"
echo "POST_STIME=$(echo "$PROC_STAT" | awk '{print $2}')"
echo "VM_HWM_KB=$(awk '/^VmHWM:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)"
echo "VM_RSS_KB=$(awk '/^VmRSS:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)"
echo "POST_CG_USER_US=$(awk '/^user_usec/{print $2}' "/sys/fs/cgroup${CG}/cpu.stat" 2>/dev/null || echo 0)"
echo "POST_CG_SYS_US=$(awk '/^system_usec/{print $2}' "/sys/fs/cgroup${CG}/cpu.stat" 2>/dev/null || echo 0)"
echo "POST_CG_USAGE_US=$(awk '/^usage_usec/{print $2}' "/sys/fs/cgroup${CG}/cpu.stat" 2>/dev/null || echo 0)"
echo "CG_MEM_PEAK_BYTES=$(cat "/sys/fs/cgroup${CG}/memory.peak" 2>/dev/null || echo 0)"
echo "POST_UDP_RCV_ERR=$(awk '/^Udp:/{if(n++==1) print $6}' /proc/net/snmp 2>/dev/null || echo 0)"
sudo systemctl stop "${UNIT}.service" >/dev/null 2>&1 || true
REMOTE_STOP

  # 4. Parse and verify Prometheus transport counters + compute exact resource deltas
  python3 - "$workload" "$backend" "$proto" "$metric_key" \
    "${OUT_DIR}/${case_id}.load.txt" "${OUT_DIR}/${case_id}.metrics.txt" \
    "$clk_tck" "$pre_u" "$pre_s" "$pre_cgu" "$pre_cgs" "$pre_cgt" "$pre_udp_err" \
    >> "$RESULTS_TSV" <<'PYPARSE'
import sys

workload, backend, proto, metric_key, load_file, met_file = sys.argv[1:7]
clk_tck = float(sys.argv[7])
pre_u, pre_s = int(sys.argv[8]), int(sys.argv[9])
pre_cgu, pre_cgs, pre_cgt = int(sys.argv[10]), int(sys.argv[11]), int(sys.argv[12])
pre_udp_err = int(sys.argv[13])

load = {}
with open(load_file) as f:
    for line in f:
        if "=" in line:
            k, v = line.strip().split("=", 1)
            load[k] = v

prom = {}
post = {}
in_post = False
transport_backend = "unknown"
with open(met_file) as f:
    for raw in f:
        line = raw.strip()
        if line == "=== PROC_POST ===":
            in_post = True
            continue
        if in_post:
            if "=" in line:
                k, v = line.split("=", 1)
                post[k] = v
        else:
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                prom[parts[0]] = parts[1]
                if parts[0].startswith('hallow_transport_backend{backend="') and parts[1] == "1":
                    transport_backend = parts[0].split('"')[1]

expected_be = "io_uring" if backend == "iouring" else "tokio"
if transport_backend != expected_be:
    sys.stderr.write(f"ERROR: {workload}/{backend} expected backend={expected_be}, got {transport_backend}\n")
    sys.exit(1)

fixed_reuses = int(prom.get("hallow_transport_fixed_buf_reuses_total", "0"))
if backend == "iouring" and fixed_reuses <= 0:
    sys.stderr.write(f"ERROR: {workload}/iouring had hallow_transport_fixed_buf_reuses_total=0 (IORING_REGISTER_BUFFERS did not engage!)\n")
    sys.exit(1)

if proto == "udp":
    transport_ops = int(prom.get("hallow_transport_udp_datagrams_total", "0"))
else:
    transport_ops = int(prom.get("hallow_transport_tcp_bytes_total", "0"))

bp_drops = int(prom.get("hallow_source_backpressure_drops_total", "0"))
ingested_prom = int(prom.get(metric_key, load.get("INGESTED", "0")))
sent = int(load["SENT"])
ingest_s = float(load["INGEST_S"])
send_s = float(load["SEND_S"])
ev_per_sec = ingested_prom / ingest_s if ingest_s > 0 else 0.0
drop_pct = ((sent - ingested_prom) * 100.0 / sent) if (sent > 0 and sent >= ingested_prom) else 0.0

user_s = max(0, int(post["POST_CG_USER_US"]) - pre_cgu) / 1e6
sys_s = max(0, int(post["POST_CG_SYS_US"]) - pre_cgs) / 1e6
total_cpu_s = max(0, int(post["POST_CG_USAGE_US"]) - pre_cgt) / 1e6
proc_user_s = max(0, int(post["POST_UTIME"]) - pre_u) / clk_tck
proc_sys_s = max(0, int(post["POST_STIME"]) - pre_s) / clk_tck
peak_rss_mib = int(post["VM_HWM_KB"]) / 1024.0
cg_mem_peak_mib = int(post["CG_MEM_PEAK_BYTES"]) / (1024.0 * 1024.0)
rcvbuf_err_delta = max(0, int(post["POST_UDP_RCV_ERR"]) - pre_udp_err)

sys.stderr.write(
    f"    VERIFIED: backend={transport_backend} ingested={ingested_prom}/{sent} "
    f"({drop_pct:.2f}% drop) wall={ingest_s:.3f}s rate={ev_per_sec:,.0f} ev/s "
    f"cpu={total_cpu_s:.3f}s (user={user_s:.3f}s sys={sys_s:.3f}s) "
    f"peak_rss={peak_rss_mib:.1f} MiB fixed_buf_reuses={fixed_reuses} bp_drops={bp_drops}\n"
)

print(
    f"{workload}\t{backend}\t{proto}\t{sent}\t{ingested_prom}\t{drop_pct:.3f}\t"
    f"{send_s:.4f}\t{ingest_s:.4f}\t{ev_per_sec:.1f}\t{load['BATCH_P50_US']}\t{load['BATCH_P99_US']}\t"
    f"{user_s:.4f}\t{sys_s:.4f}\t{total_cpu_s:.4f}\t{proc_user_s:.4f}\t{proc_sys_s:.4f}\t"
    f"{peak_rss_mib:.2f}\t{cg_mem_peak_mib:.2f}\t{transport_backend}\t{fixed_reuses}\t"
    f"{transport_ops}\t{bp_drops}\t{rcvbuf_err_delta}"
)
PYPARSE
}

echo ""
echo "==> [5/6] Executing 4 Head-to-Head Network Workloads (Tokio vs Linux io_uring)"
run_case "syslog_tcp"  "tokio"   "syslog-tcp"  "tcp" 6514 "$SYSLOG_TCP_EVENTS"  "$TCP_CONNS"   'hallow_source_events_total{source="syslog"}'
run_case "syslog_tcp"  "iouring" "syslog-tcp"  "tcp" 6514 "$SYSLOG_TCP_EVENTS"  "$TCP_CONNS"   'hallow_source_events_total{source="syslog"}'

run_case "syslog_udp"  "tokio"   "syslog-udp"  "udp" 5140 "$SYSLOG_UDP_EVENTS"  "$UDP_THREADS" 'hallow_source_events_total{source="syslog"}'
run_case "syslog_udp"  "iouring" "syslog-udp"  "udp" 5140 "$SYSLOG_UDP_EVENTS"  "$UDP_THREADS" 'hallow_source_events_total{source="syslog"}'

run_case "statsd_tcp"  "tokio"   "statsd-tcp"  "tcp" 8125 "$STATSD_TCP_EVENTS"  "$TCP_CONNS"   'hallow_source_events_total{source="statsd"}'
run_case "statsd_tcp"  "iouring" "statsd-tcp"  "tcp" 8125 "$STATSD_TCP_EVENTS"  "$TCP_CONNS"   'hallow_source_events_total{source="statsd"}'

run_case "netflow_udp" "tokio"   "netflow-udp" "udp" 2055 "$NETFLOW_UDP_EVENTS" "$UDP_THREADS" 'hallow_source_events_total{source="netflow"}'
run_case "netflow_udp" "iouring" "netflow-udp" "udp" 2055 "$NETFLOW_UDP_EVENTS" "$UDP_THREADS" 'hallow_source_events_total{source="netflow"}'


echo ""
echo "==> [6b] Real Linux AL2023 Edge Agent E2E (/proc host_metrics + systemd-journald + prometheus_scrape + CRI/Docker)"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash <<'REMOTE_EDGE_E2E' | tee "${OUT_DIR}/linux-edge-e2e.log"
set -euo pipefail
sudo pkill -9 -x hallow-tokio >/dev/null 2>&1 || true
sudo pkill -9 -x hallow-iouring >/dev/null 2>&1 || true
rm -rf /tmp/hallow-edge-e2e && mkdir -p /tmp/hallow-edge-e2e/var/log/pods/prod_checkout-9a_uid99/web
cat > /tmp/hallow-edge-e2e/var/log/pods/prod_checkout-9a_uid99/web/0.log <<'EOF'
2026-12-25T10:15:30.100000000Z stdout P linux_cri_p1 user=alice@example.com 
2026-12-25T10:15:30.100000001Z stdout F linux_cri_p2 ok
{"log":"linux_docker_json secret=4111-1111-1111-1111\n","stream":"stderr","time":"2026-12-25T10:15:31.000000000Z"}
EOF

cat > /tmp/hallow-edge-e2e/cap.py <<'PY'
import http.server, json, threading

stats = {"log_posts": 0, "metric_posts": 0, "log_bytes": 0, "metric_bytes": 0, "bodies": []}
lock = threading.Lock()

class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        with lock:
            if "metrics" in self.path:
                stats["metric_posts"] += 1
                stats["metric_bytes"] += len(body)
            else:
                stats["log_posts"] += 1
                stats["log_bytes"] += len(body)
                stats["bodies"].append(body.decode("utf-8", errors="replace"))
        self.send_response(200)
        self.end_headers()
    def do_GET(self):
        with lock:
            txt = "\n".join(stats["bodies"])
            out = {
                "log_posts": stats["log_posts"],
                "metric_posts": stats["metric_posts"],
                "log_bytes": stats["log_bytes"],
                "metric_bytes": stats["metric_bytes"],
                "has_journald": "hallow_linux_journald_probe_seq=20" in txt,
                "has_cri": "linux_cri_p1" in txt and "linux_cri_p2" in txt,
                "has_docker": "linux_docker_json" in txt,
                "pii_leaks": int("alice@example.com" in txt or "4111-1111-1111-1111" in txt),
            }
        b = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def log_message(self, fmt, *args): pass

http.server.ThreadingHTTPServer(("127.0.0.1", 19991), H).serve_forever()
PY

sudo systemctl stop hallow-edge-cap.service hallow-edge-sut.service >/dev/null 2>&1 || true
sudo systemctl reset-failed hallow-edge-cap.service hallow-edge-sut.service >/dev/null 2>&1 || true
sudo systemd-run --unit=hallow-edge-cap --quiet /usr/bin/python3 /tmp/hallow-edge-e2e/cap.py
sleep 0.5

cat > /tmp/hallow-edge-e2e/edge.toml <<'TOML'
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "127.0.0.1:9090"
engine_shards = 2

[hot_export]
enabled = false

[cold_tap]
enabled = false

[logs]
enabled = false

[cardinality]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "pii_edge"
filter = "true"
pipeline = "pii_pipe"

[[pipelines.pipelines]]
name = "pii_pipe"
steps = [{ type = "redact_pii" }]

[sources.host_metrics]
enabled = true
interval_ms = 500
service = "linux-al2023-host"

[sources.journald]
enabled = true
checkpoint_path = "/tmp/hallow-edge-e2e/journald.cursor"
service = "linux-journald"
batch_size = 16
flush_interval_ms = 200

[sources.prometheus_scrape]
enabled = true
scrape_interval_ms = 1000
scrape_timeout_ms = 900

[[sources.prometheus_scrape.targets]]
url = "http://127.0.0.1:9090/metrics"
job = "hallow-linux-self"
service = "hallow-linux-self"

[sources.files]
enabled = true
paths = ["/tmp/hallow-edge-e2e/var/log/pods/**/*.log"]
checkpoint_path = "/tmp/hallow-edge-e2e/files.ckpt.json"
poll_interval_ms = 100
container_log_format = "auto"

[destinations]
enabled = true

[[destinations.destinations]]
name = "cap_logs"
kind = "webhook"
endpoint = "http://127.0.0.1:19991/logs"
signals = ["logs"]

[[destinations.destinations]]
name = "cap_metrics"
kind = "otlp_http"
endpoint = "http://127.0.0.1:19991/v1/metrics"
signals = ["metrics"]

[[destinations.routes]]
name = "r_logs"
match_signal = "logs"
match_service = "*"
targets = ["cap_logs"]

[[destinations.routes]]
name = "r_metrics"
match_signal = "metrics"
match_service = "*"
targets = ["cap_metrics"]
TOML

"$HOME/bin/hallow-tokio" validate -c /tmp/hallow-edge-e2e/edge.toml
sudo systemd-run --unit=hallow-edge-sut --quiet \
  -p WorkingDirectory=/tmp/hallow-edge-e2e \
  "$HOME/bin/hallow-tokio" run -c /tmp/hallow-edge-e2e/edge.toml

for _ in $(seq 1 40); do
  curl -sf http://127.0.0.1:9090/readyz >/dev/null 2>&1 && break
  sleep 0.2
done

for i in $(seq 1 20); do
  logger -t hallow-edge-probe "hallow_linux_journald_probe_seq=${i} email=alice@example.com"
done

sleep 3
MET="$(curl -fsS http://127.0.0.1:9090/metrics)"
CAP="$(curl -fsS http://127.0.0.1:19991/stats)"
echo "LINUX_EDGE_CAP=${CAP}"
HOST_DP="$(printf '%s\n' "$MET" | awk '/^hallow_edge_host_metrics_datapoints_total/{print $2}')"
HOST_SCRAPES="$(printf '%s\n' "$MET" | awk '/^hallow_edge_host_metrics_scrapes_total/{print $2}')"
JRNL_REC="$(printf '%s\n' "$MET" | awk '/^hallow_edge_journald_records_total/{print $2}')"
JRNL_SAVES="$(printf '%s\n' "$MET" | awk '/^hallow_edge_journald_cursor_saves_total/{print $2}')"
PROM_SAMPLES="$(printf '%s\n' "$MET" | awk '/^hallow_source_prometheus_scrape_samples_scraped_total/{print $2}')"
CRI_UNWRAP="$(printf '%s\n' "$MET" | awk '/^hallow_edge_container_logs_unwrapped_total/{print $2}')"
CRI_PART="$(printf '%s\n' "$MET" | awk '/^hallow_edge_cri_partials_reassembled_total/{print $2}')"
echo "LINUX_EDGE_METRICS: host_scrapes=${HOST_SCRAPES:-0} host_dp=${HOST_DP:-0} journald_records=${JRNL_REC:-0} journald_cursor_saves=${JRNL_SAVES:-0} prom_samples=${PROM_SAMPLES:-0} cri_unwrapped=${CRI_UNWRAP:-0} cri_partials=${CRI_PART:-0}"
test "${HOST_DP:-0}" -ge 10
test "${JRNL_REC:-0}" -ge 20
test -s /tmp/hallow-edge-e2e/journald.cursor
test "${PROM_SAMPLES:-0}" -gt 50
test "${CRI_UNWRAP:-0}" -eq 2
test "${CRI_PART:-0}" -eq 1
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["metric_posts"] >= 2 and d["metric_bytes"] > 500, d
assert d["log_posts"] >= 1 and d["has_journald"] and d["has_cri"] and d["has_docker"], d
assert d["pii_leaks"] == 0, d
print("LINUX_EDGE_E2E_100PCT_PASS")
' "$CAP"
sudo systemctl stop hallow-edge-sut.service hallow-edge-cap.service >/dev/null 2>&1 || true
REMOTE_EDGE_E2E

echo ""
echo "==> [6/6] Generating Sanitized Markdown Shootout Summary"
SUMMARY_MD="${OUT_DIR}/summary.md"

python3 - "$RESULTS_TSV" "${OUT_DIR}/sut-build.log" "$AWS_REGION" "$INSTANCE_TYPE" "$AMI_ID" "$RING_ENTRIES" "$FIXED_BUFFER_COUNT" "$UDP_INFLIGHT" > "$SUMMARY_MD" <<'PYREPORT'
import csv, sys

tsv_path, build_log, region, itype, ami, ring_entries, fixed_buf_count, udp_inflight = sys.argv[1:9]
meta = {}
with open(build_log) as f:
    for line in f:
        for k in ("TOKIO_VERSION", "URING_VERSION", "SUT_KERNEL", "SUT_CPU", "SUT_RMEM_MAX", "SUT_TOKIO_BYTES", "SUT_URING_BYTES"):
            if line.startswith(k + "="):
                meta[k] = line.strip().split("=", 1)[1]

rows = list(csv.DictReader(open(tsv_path), delimiter="\t"))

print("# Hallow Linux `io_uring` vs `Tokio` Kernel Shootout (AWS EC2)")
print()
print("## Environment")
print(f"- **Topology:** 2x `{itype}` (`SUT` + `LOADGEN`), same VPC subnet, `{region}`, AMI `{ami}`")
print(f"- **Kernel:** `{meta.get('SUT_KERNEL', 'unknown')}` | **CPU:** `{meta.get('SUT_CPU', 'unknown').strip()}`")
print(f"- **Socket ceiling:** `net.core.rmem_max={meta.get('SUT_RMEM_MAX', 'unknown')}`, `LimitMEMLOCK=infinity`")
print(f"- **Tokio binary:** `{meta.get('TOKIO_VERSION', 'unknown')}` ({int(meta.get('SUT_TOKIO_BYTES', '0')):,} bytes)")
print(f"- **io_uring binary:** `{meta.get('URING_VERSION', 'unknown')}` ({int(meta.get('SUT_URING_BYTES', '0')):,} bytes)")
print(f"- **`[io_uring]` config:** `ring_entries = {ring_entries}`, `fixed_buffer_count = {fixed_buf_count}`, `fixed_buffer_bytes = 65536`, `ring_workers = 8`, `udp_inflight = {udp_inflight}`, `pin_ring_cores = true`, `sqpoll = false`")
print()
print("## Head-to-Head Results")
print()
print("| Workload | Backend | Sent | Ingested | Drop % | Wall (s) | Throughput (ev/s) | Batch p99 (us) | CPU User (s) | CPU Sys (s) | Total CPU (s) | Peak VmRSS (MiB) | `fixed_buf_reuses` | BP Drops |")
print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
for r in rows:
    print(
        f"| `{r['workload']}` | `{r['transport_backend']}` | {int(r['sent']):,} | {int(r['ingested']):,} | "
        f"{float(r['drop_pct']):.2f}% | {float(r['ingest_s']):.3f} | {float(r['ev_per_sec']):,.0f} | "
        f"{float(r['batch_p99_us']):,.1f} | {float(r['user_s']):.3f} | {float(r['sys_s']):.3f} | "
        f"{float(r['total_cpu_s']):.3f} | {float(r['peak_rss_mib']):.1f} | {int(r['fixed_buf_reuses']):,} | "
        f"{int(r['backpressure_drops']):,} |"
    )

print()
print("## Delta Summary (`io_uring` vs `tokio`)")
print()
print("| Workload | Throughput Ratio (`io_uring / tokio`) | Wall Time Delta | Total CPU Delta | Kernel Sys CPU Delta | Peak VmRSS Delta | UDP Drop Delta |")
print("|---|---:|---:|---:|---:|---:|---:|")
by_wl = {}
for r in rows:
    by_wl.setdefault(r["workload"], {})[r["backend"]] = r

for wl in ("syslog_tcp", "syslog_udp", "statsd_tcp", "netflow_udp"):
    t = by_wl[wl]["tokio"]
    u = by_wl[wl]["iouring"]
    t_ev, u_ev = float(t["ev_per_sec"]), float(u["ev_per_sec"])
    ratio = (u_ev / t_ev) if t_ev > 0 else 0.0
    t_w, u_w = float(t["ingest_s"]), float(u["ingest_s"])
    w_pct = ((u_w - t_w) / t_w * 100.0) if t_w > 0 else 0.0
    t_c, u_c = float(t["total_cpu_s"]), float(u["total_cpu_s"])
    c_pct = ((u_c - t_c) / t_c * 100.0) if t_c > 0 else 0.0
    t_s, u_s = float(t["sys_s"]), float(u["sys_s"])
    s_pct = ((u_s - t_s) / t_s * 100.0) if t_s > 0 else 0.0
    rss_diff = float(u["peak_rss_mib"]) - float(t["peak_rss_mib"])
    drop_diff = float(u["drop_pct"]) - float(t["drop_pct"])
    drop_str = f"{drop_diff:+.2f} pp" if t["proto"] == "udp" else "0.00 pp (TCP)"
    print(f"| `{wl}` | {ratio:.2f}x ({(ratio-1)*100:+.1f}%) | {w_pct:+.1f}% | {c_pct:+.1f}% | {s_pct:+.1f}% | {rss_diff:+.1f} MiB | {drop_str} |")
PYREPORT

cp "$SUMMARY_MD" "${BASE_OUT_DIR}/latest-summary.md"
cat "$SUMMARY_MD"
echo ""
echo "==> Full raw artifacts & metrics saved to: ${OUT_DIR}"
