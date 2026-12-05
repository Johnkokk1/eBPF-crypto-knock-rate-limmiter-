#include <uapi/linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>

#define KNOCK_PORT 9999
#define PROTECTED_PORT 8080
#define ACCESS_DURATION_NS (30ULL * 1000000000ULL) // Unlock for 30s
#define MAX_CLOCK_DRIFT_SEC 5

// Rate Limiter Threshold: Max 10 packets per 1-second window per IP
#define MAX_PKTS_PER_SEC 50

//shared 128-bit key
#define SECRET_KEY_1 0xDEADBEEFCAFEBABEULL
#define SECRET_KEY_2 0x0123456789ABCDEFULL

// Payload sent inside the UDP knock packet (16 bytes total)
struct knock_payload {
    u64 timestamp;
    u64 token;
};

struct knock_event {
    u32 src_ip;
    u32 status; // 1=VALID, 2=INVALID_SIG, 3=REPLAY, 4=RATE_LIMITED
};

// Tracks packet count per IP within the current 1-second window
struct rate_state {
    u64 window_sec; // Which second we are currently counting
    u32 count;      // Packets count from this ip
};

// Maps:
// 1. allowed_ips: Key = Client IP, Value = Kernel expiry time (ns)
BPF_HASH(allowed_ips, u32, u64);

// 2. boot_offset: Key = 0, Value = (Unix Epoch Time - Kernel Boot Time) in seconds
//    Python populates this so the kernel knows the real wall-clock Unix time!
BPF_ARRAY(boot_offset, u64, 1);

// 3. last_used_ts: Anti-replay map storing the last accepted timestamp per IP
BPF_HASH(last_used_ts, u32, u64);

// LRU Hash automatically evicts oldest inactive ips when full with 10k max ips
BPF_TABLE("lru_hash", u32, struct rate_state, rate_limit_map, 10000);

BPF_PERF_OUTPUT(events);

// signature check tihs SipHash 2-4 (here i use SECRET KEYS 1&2,ts and source-ip)
static inline u64 compute_signature(u64 ts, u32 src_ip) {
    u64 h = ts ^ SECRET_KEY_1 ^ ((u64)src_ip << 32 | src_ip);
    h = (h << 13) | (h >> 51);
    h *= SECRET_KEY_2;
    h ^= (h >> 33);
    return h;
}

int xdp_crypto_knock(struct xdp_md *ctx) {
    //for header checks 
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // Parse Ethernet
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != htons(ETH_P_IP))
        return XDP_PASS;

    // Parse IPv4
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    //get time
    u32 src_ip = ip->saddr;
    u64 now_ns = bpf_ktime_get_ns();
    u64 current_sec = now_ns / 1000000000ULL;

    //LAYER 1: Fixed window rate limmiter 
    struct rate_state *rs = rate_limit_map.lookup(&src_ip);
    if (rs) {
        if (rs->window_sec == current_sec) {
            // inside the same 1-second window atomically increment counter
            __sync_fetch_and_add(&rs->count, 1);

            if (rs->count > MAX_PKTS_PER_SEC) {
                // Alert Python ONLY on the exact packet that crosses the threshold
                if (rs->count == MAX_PKTS_PER_SEC + 1) {
                    struct knock_event evt = {.src_ip = src_ip, .status = 4};
                    events.perf_submit(ctx, &evt, sizeof(evt));
                }
                return XDP_DROP; // Drops flood packets 
            }
        } else {
            // New second started: reset window and count
            rs->window_sec = current_sec;
            rs->count = 1;
        }
    } else {
        // First time seeing this IP: initialize entry in LRU map
        struct rate_state new_rs = {.window_sec = current_sec, .count = 1};
        rate_limit_map.update(&src_ip, &new_rs);
    }

    // LAYER 2: cryptographic knock verification (UDP Port 9999)
    if (ip->protocol == IPPROTO_UDP) {
        //udp header check/ points to the start of udp
        struct udphdr *udp = (void *)(ip + 1);
        //bounds check
        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;
        //Network packets store multi-byte numbers in Big-Endian byte order and htons convert it to little endian ex.0x270F -> 0xF072
        if (udp->dest == htons(KNOCK_PORT)) {
            struct knock_payload *kp = (void *)(udp + 1);
            if ((void *)(kp + 1) > data_end)
                return XDP_DROP;
            //loads ip and status to send to python 
            struct knock_event evt = {.src_ip = src_ip, .status = 0};

            // Verify Signature
            if (kp->token != compute_signature(kp->timestamp, src_ip)) {
                evt.status = 2;
                events.perf_submit(ctx, &evt, sizeof(evt));
                return XDP_DROP;
            }

            // Verify Timestamp Freshness & Anti-Replay
            u32 idx = 0;
            u64 *offset = boot_offset.lookup(&idx);
            if (!offset)
                return XDP_DROP;

            u64 current_unix_sec = current_sec + *offset;
            s64 time_diff = (s64)current_unix_sec - (s64)kp->timestamp;
            u64 *prev_ts = last_used_ts.lookup(&src_ip);

            if (time_diff < -MAX_CLOCK_DRIFT_SEC || time_diff > MAX_CLOCK_DRIFT_SEC ||
                (prev_ts && kp->timestamp <= *prev_ts)) {
                evt.status = 3;
                events.perf_submit(ctx, &evt, sizeof(evt));
                return XDP_DROP;
            }

            // Valid Knock -> Unlock port 8080 for 30s
            last_used_ts.update(&src_ip, &kp->timestamp);
            u64 expiry = now_ns + ACCESS_DURATION_NS;
            allowed_ips.update(&src_ip, &expiry);

            evt.status = 1;
            events.perf_submit(ctx, &evt, sizeof(evt));
            return XDP_DROP;
        }
    }

    // LAYER 3: ACCESS CONTROL FOR PROTECTED SERVICE (TCP Port 8080)
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)(ip + 1);
        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;

        if (tcp->dest == htons(PROTECTED_PORT)) {
            u64 *expiry = allowed_ips.lookup(&src_ip);
            if (expiry) {
                if (now_ns < *expiry) {
                    return XDP_PASS;
                } else {
                    allowed_ips.delete(&src_ip);
                }
            }
            return XDP_DROP;
        }
    }

    return XDP_PASS;
}