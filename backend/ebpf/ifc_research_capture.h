/* Research-only capture, compiled with -DIFC_RESEARCH_CAPTURE.
 * No content, paths, IPs, PID, verdict or run hash in emitted records.
 * Single selected task/thread, isolated guest only. No production loader.
 */
struct research_control {
	__u64 run_hash;
	__u64 attempted;
	__u64 dropped;
	__u32 tid;
	__u32 active;
};
struct research_record {
	__u64 sequence;
	__u64 monotonic_ns;
	__u32 conf_taint;
	__u32 integ_taint;
	__u32 cap_mask;
	__u32 spawn_budget;
	__u32 lease_generation;
	__u8 hook;
	__u8 read;
	__u8 write;
	__u8 known;
	__u8 nonloop;
	__u8 pad[7];
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct research_control);
} research_ctrl SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} research_events SEC(".maps");

static __always_inline void research_emit(struct ifc_task_label *lbl, __u8 hook,
					 bool rd, bool wr, bool known, bool nonloop)
{
	__u32 zero = 0;
	struct research_control *c = bpf_map_lookup_elem(&research_ctrl, &zero);
	__u64 id = bpf_get_current_pid_tgid();
	if (!c || !c->active || (__u32)id != c->tid ||
	    (__u32)(id >> 32) != c->tid || lbl->run_id_hash != c->run_hash)
		return;
	/* Only this single-thread workload writes these counters. Read after exit. */
	__u64 seq = ++c->attempted;
	struct research_record *e = bpf_ringbuf_reserve(&research_events, sizeof(*e), 0);
	if (!e) {
		c->dropped++;
		return;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->sequence = seq;
	e->monotonic_ns = bpf_ktime_get_ns();
	e->conf_taint = lbl->conf_taint;
	e->integ_taint = lbl->integ_taint;
	e->cap_mask = lbl->cap_mask;
	e->spawn_budget = lbl->spawn_budget;
	e->lease_generation = lbl->generation;
	e->hook = hook;
	e->read = rd;
	e->write = wr;
	e->known = known;
	e->nonloop = nonloop;
	bpf_ringbuf_submit(e, 0);
}

/* 0 unknown, 1 loopback, 2 validated non-loopback IP. Never log addresses. */
static __always_inline __u8 research_address(void *addr, int len)
{
	__u16 fam = 0;
	if (!addr || len < (int)sizeof(fam) ||
	    bpf_probe_read_kernel(&fam, sizeof(fam), addr))
		return 0;
	if (fam == AF_INET && len >= (int)sizeof(struct sockaddr_in)) {
		struct sockaddr_in a = {};
		if (bpf_probe_read_kernel(&a, sizeof(a), addr) || !a.sin_addr.s_addr)
			return 0;
		return is_loopback_ipv4(a.sin_addr.s_addr) ? 1 : 2;
	}
	if (fam == AF_INET6 && len >= (int)sizeof(struct sockaddr_in6)) {
		struct sockaddr_in6 a = {};
		if (bpf_probe_read_kernel(&a, sizeof(a), addr))
			return 0;
		__be32 *w = a.sin6_addr.in6_u.u6_addr32;
		if (!(w[0] | w[1] | w[2] | w[3]))
			return 0;
		return is_loopback_ip6_words(w) ? 1 : 2;
	}
	return 0;
}

static __always_inline __u8 research_peer(struct socket *sock, struct msghdr *msg)
{
	if (msg) {
		void *name = BPF_CORE_READ(msg, msg_name);
		int len = BPF_CORE_READ(msg, msg_namelen);
		if (name)
			return research_address(name, len);
	}
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;
	__u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (fam == AF_INET) {
		__be32 a = 0;
		if (BPF_CORE_READ_INTO(&a, sk, __sk_common.skc_daddr) || !a)
			return 0;
		return is_loopback_ipv4(a) ? 1 : 2;
	}
	if (fam == AF_INET6) {
		__be32 w[4] = {};
		if (BPF_CORE_READ_INTO(&w, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr32) ||
		    !(w[0] | w[1] | w[2] | w[3]))
			return 0;
		return is_loopback_ip6_words(w) ? 1 : 2;
	}
	return 0;
}

#define RESEARCH_CAPTURE(lbl, hook, rd, wr) research_emit(lbl, hook, rd, wr, false, false)
#define RESEARCH_NET(lbl, hook, classification) do { \
	__u8 rc = (classification); \
	research_emit(lbl, hook, false, false, rc != 0, rc == 2); \
} while (0)
