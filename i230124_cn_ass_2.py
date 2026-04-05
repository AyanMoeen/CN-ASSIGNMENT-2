"""
Assignment #2 - DNS Server Simulation
Implements Root-Level, Top-Level (TLD), and Authoritative-Level DNS servers.
Supports both Recursive (Sequential) and Iterative DNS resolution.
Uses the DNS message format with 16-bit identification and 16-bit flags.
Includes DNS record list, caching with auto-flush on full cache.
"""

import struct
import random
import time
from collections import OrderedDict

# ─────────────────────────────────────────────────────────────────────────────
# DNS MESSAGE FORMAT  (Figure 02)
# ─────────────────────────────────────────────────────────────────────────────

FLAGS_QR_QUERY    = 0x0000   # Query
FLAGS_QR_REPLY    = 0x8000   # Reply  (bit 15 set)
FLAGS_RD          = 0x0100   # Recursion Desired
FLAGS_RA          = 0x0080   # Recursion Available
FLAGS_AA          = 0x0400   # Authoritative Answer (reply is authoritative)

RECORD_TYPES = {"A": 1, "NS": 2, "MX": 15}


class DNSMessage:
    """
    Mirrors the DNS protocol message format.
      Header  : identification (16 bit) | flags (16 bit)
                # questions | # answer RRs
                # authority RRs | # additional RRs
      Body    : questions  (variable)
                answers    (variable)
                authority  (variable)
                additional (variable)
    """

    def __init__(self, identification=None):
        # Header
        self.identification: int = identification if identification is not None \
            else random.randint(0, 0xFFFF)       # 16-bit ID
        self.flags:          int = FLAGS_QR_QUERY  # 16-bit flags

        # Counts  (derived from the lists below, kept for display)
        self.num_questions:   int = 0
        self.num_answers:     int = 0
        self.num_authority:   int = 0
        self.num_additional:  int = 0

        # Variable-length sections
        self.questions:   list = []   # [(name, type)]
        self.answers:     list = []   # [(name, type, data)]
        self.authority:   list = []   # [(name, type, data)]
        self.additional:  list = []   # [(name, type, data)]

    # ── convenience setters ────────────────────────────────────────────────
    def set_query(self, name: str, qtype: str = "A", recursion_desired: bool = False):
        self.flags = FLAGS_QR_QUERY
        if recursion_desired:
            self.flags |= FLAGS_RD
        self.questions = [(name, qtype)]
        self.num_questions = 1

    def set_reply(self, authoritative: bool = False, recursion_available: bool = False):
        self.flags |= FLAGS_QR_REPLY
        if authoritative:
            self.flags |= FLAGS_AA
        if recursion_available:
            self.flags |= FLAGS_RA

    def is_query(self) -> bool:
        return (self.flags & FLAGS_QR_REPLY) == 0

    def is_reply(self) -> bool:
        return (self.flags & FLAGS_QR_REPLY) != 0

    def recursion_desired(self) -> bool:
        return (self.flags & FLAGS_RD) != 0

    def is_authoritative(self) -> bool:
        return (self.flags & FLAGS_AA) != 0

    def add_answer(self, name, rtype, data):
        self.answers.append((name, rtype, data))
        self.num_answers = len(self.answers)

    def add_authority(self, name, rtype, data):
        self.authority.append((name, rtype, data))
        self.num_authority = len(self.authority)

    def add_additional(self, name, rtype, data):
        self.additional.append((name, rtype, data))
        self.num_additional = len(self.additional)

    # ── encode / decode (simplified binary packing for demonstration) ──────
    def encode(self) -> bytes:
        """Pack header into 12 bytes (RFC 1035 style)."""
        return struct.pack(
            "!HHHHHH",
            self.identification & 0xFFFF,
            self.flags          & 0xFFFF,
            self.num_questions,
            self.num_answers,
            self.num_authority,
            self.num_additional,
        )

    @staticmethod
    def decode_header(raw: bytes) -> "DNSMessage":
        """Unpack only the fixed 12-byte header."""
        ident, flags, nq, na, nauth, nadd = struct.unpack("!HHHHHH", raw[:12])
        msg = DNSMessage(identification=ident)
        msg.flags         = flags
        msg.num_questions  = nq
        msg.num_answers    = na
        msg.num_authority  = nauth
        msg.num_additional = nadd
        return msg

    def __repr__(self):
        direction = "REPLY" if self.is_reply() else "QUERY"
        rd  = " RD"  if self.recursion_desired() else ""
        ra  = " RA"  if (self.flags & FLAGS_RA)  else ""
        aa  = " AA"  if self.is_authoritative()  else ""
        return (
            f"DNSMessage(id=0x{self.identification:04X}, {direction}{rd}{ra}{aa}, "
            f"Q={self.num_questions}, Ans={self.num_answers}, "
            f"Auth={self.num_authority}, Add={self.num_additional})"
        )


# ─────────────────────────────────────────────────────────────────────────────
# DNS CACHE  (with auto-flush when full)
# ─────────────────────────────────────────────────────────────────────────────

class DNSCache:
    """
    LRU-style cache for DNS records.
    Auto-flushes ALL entries when capacity is reached (as required by the assignment).
    """

    def __init__(self, capacity: int = 10):
        self.capacity = capacity
        self._store: OrderedDict = OrderedDict()  # key -> (records, timestamp)

    def get(self, name: str):
        """Return cached records for *name*, or None if not present."""
        if name in self._store:
            records, ts = self._store[name]
            self._store.move_to_end(name)   # mark as recently used
            print(f"  [CACHE HIT]  '{name}'  (cached at {time.strftime('%H:%M:%S', time.localtime(ts))})")
            return records
        return None

    def put(self, name: str, records: list):
        """Insert / update *name* in the cache.  Auto-flushes if full."""
        if name in self._store:
            self._store.move_to_end(name)
        else:
            if len(self._store) >= self.capacity:
                print(f"\n  [CACHE FULL]  Auto-flushing all {len(self._store)} cached entries.\n")
                self._store.clear()
        self._store[name] = (records, time.time())
        print(f"  [CACHE STORE] '{name}' -> {records}")

    def show(self):
        if not self._store:
            print("  (cache is empty)")
            return
        print(f"  Cache ({len(self._store)}/{self.capacity} entries):")
        for k, (v, ts) in self._store.items():
            print(f"    {k:30s} -> {v}  (at {time.strftime('%H:%M:%S', time.localtime(ts))})")


# ─────────────────────────────────────────────────────────────────────────────
# DNS RECORD DATABASE
# Actual record structure: {domain: {type: [values]}}
# ─────────────────────────────────────────────────────────────────────────────

# Root server knows only TLD name-server delegations
ROOT_RECORDS = {
    "com":  {"NS": ["tld-com.root-servers.net"]},
    "edu":  {"NS": ["tld-edu.root-servers.net"]},
    "org":  {"NS": ["tld-org.root-servers.net"]},
    "net":  {"NS": ["tld-net.root-servers.net"]},
}

# TLD servers know authoritative name-server delegations per domain
TLD_RECORDS = {
    # .com
    "google.com":   {"NS": ["ns1.google.com", "ns2.google.com",
                             "ns3.google.com", "ns4.google.com"]},
    "amazon.com":   {"NS": ["ns1.p31.dynect.net", "ns2.p31.dynect.net"]},
    "facebook.com": {"NS": ["a.ns.facebook.com", "b.ns.facebook.com"]},
    "microsoft.com":{"NS": ["ns1.msft.net", "ns2.msft.net"]},
    # .edu
    "mit.edu":      {"NS": ["bitsy.mit.edu", "strawb.mit.edu"]},
    "cs.umass.edu": {"NS": ["dns.cs.umass.edu"]},
    "poly.edu":     {"NS": ["dns.poly.edu"]},
    # .org
    "wikipedia.org":{"NS": ["ns0.wikimedia.org", "ns1.wikimedia.org"]},
}

# Authoritative servers hold actual A / MX / NS records
AUTHORITATIVE_RECORDS = {
    "google.com": {
        "A":  ["64.233.167.99", "64.233.187.99", "72.14.207.99"],
        "NS": ["ns4.google.com", "ns1.google.com", "ns2.google.com", "ns3.google.com"],
        "MX": [
            (10, "smtp4.google.com"),
            (10, "smtp1.google.com"),
            (10, "smtp2.google.com"),
            (10, "smtp3.google.com"),
        ],
    },
    "amazon.com": {
        "A":  ["176.32.98.166", "176.32.103.205", "205.251.242.103"],
        "NS": ["ns1.p31.dynect.net", "ns2.p31.dynect.net"],
        "MX": [(10, "smtp.amazon.com")],
    },
    "facebook.com": {
        "A":  ["157.240.241.35"],
        "NS": ["a.ns.facebook.com", "b.ns.facebook.com"],
        "MX": [(10, "smtpin.vvv.facebook.com")],
    },
    "microsoft.com": {
        "A":  ["20.112.52.29", "20.81.111.85"],
        "NS": ["ns1.msft.net", "ns2.msft.net"],
        "MX": [(10, "microsoft-com.mail.protection.outlook.com")],
    },
    "wikipedia.org": {
        "A":  ["91.198.174.192", "198.35.26.96"],
        "NS": ["ns0.wikimedia.org", "ns1.wikimedia.org"],
        "MX": [(10, "mx.wikimedia.org")],
    },
    "mit.edu": {
        "A":  ["18.9.22.69"],
        "NS": ["bitsy.mit.edu", "strawb.mit.edu"],
        "MX": [(10, "mx.mit.edu")],
    },
    "cs.umass.edu": {
        "A":  ["128.119.240.19"],
        "NS": ["dns.cs.umass.edu"],
        "MX": [(10, "mail.cs.umass.edu")],
    },
    "poly.edu": {
        "A":  ["199.239.136.200"],
        "NS": ["dns.poly.edu"],
        "MX": [(10, "mail.poly.edu")],
    },
    # well-known sub-domains
    "gaia.cs.umass.edu": {
        "A":  ["128.119.245.12"],
        "NS": ["dns.cs.umass.edu"],
        "MX": [],
    },
    "cis.poly.edu": {
        "A":  ["199.239.136.201"],
        "NS": ["dns.poly.edu"],
        "MX": [],
    },
}


# ─────────────────────────────────────────────────────────────────────────────
# DNS SERVER CLASSES
# ─────────────────────────────────────────────────────────────────────────────

class RootDNSServer:
    name = "Root DNS Server"

    def handle(self, msg: DNSMessage) -> DNSMessage:
        """
        Root server: answers with the NS of the appropriate TLD.
        """
        query_name, _ = msg.questions[0]
        tld = query_name.split(".")[-1]

        reply = DNSMessage(identification=msg.identification)
        reply.questions = msg.questions
        reply.num_questions = msg.num_questions
        reply.set_reply(authoritative=False)

        if tld in ROOT_RECORDS:
            for ns in ROOT_RECORDS[tld]["NS"]:
                reply.add_authority(tld, "NS", ns)
            print(f"  [{self.name}] '{query_name}' -> TLD NS for .{tld}: "
                  f"{ROOT_RECORDS[tld]['NS']}")
        else:
            print(f"  [{self.name}] Unknown TLD '.{tld}' for '{query_name}'")

        return reply


class TLDDNSServer:
    name = "TLD DNS Server"

    def handle(self, msg: DNSMessage) -> DNSMessage:
        """
        TLD server: answers with the NS of the authoritative server for the domain.
        """
        query_name, _ = msg.questions[0]

        # normalise: find the best matching registered domain
        domain = self._find_domain(query_name)

        reply = DNSMessage(identification=msg.identification)
        reply.questions = msg.questions
        reply.num_questions = msg.num_questions
        reply.set_reply(authoritative=False)

        if domain and domain in TLD_RECORDS:
            for ns in TLD_RECORDS[domain]["NS"]:
                reply.add_authority(domain, "NS", ns)
            print(f"  [{self.name}] '{query_name}' -> Auth NS for '{domain}': "
                  f"{TLD_RECORDS[domain]['NS']}")
        else:
            print(f"  [{self.name}] No TLD record for '{query_name}'")

        return reply

    @staticmethod
    def _find_domain(name: str) -> str:
        """Return the longest matching key in TLD_RECORDS."""
        for key in sorted(TLD_RECORDS.keys(), key=len, reverse=True):
            if name == key or name.endswith("." + key):
                return key
        return name   # fall through; authoritative server will NXDOMAIN


class AuthoritativeDNSServer:
    name = "Authoritative DNS Server"

    def handle(self, msg: DNSMessage) -> DNSMessage:
        """
        Authoritative server: answers with A / NS / MX records.
        """
        query_name, qtype = msg.questions[0]

        # find matching record
        domain = self._find_domain(query_name)

        reply = DNSMessage(identification=msg.identification)
        reply.questions = msg.questions
        reply.num_questions = msg.num_questions
        reply.set_reply(authoritative=True)

        if domain and domain in AUTHORITATIVE_RECORDS:
            recs = AUTHORITATIVE_RECORDS[domain]

            if qtype in recs and recs[qtype]:
                for val in recs[qtype]:
                    reply.add_answer(domain, qtype, val)
            else:
                print(f"  [{self.name}] No {qtype} record for '{domain}'")

            # always include NS in authority section
            for ns in recs.get("NS", []):
                reply.add_authority(domain, "NS", ns)

            # include A records in additional section for convenience
            for a in recs.get("A", []):
                reply.add_additional(domain, "A", a)

            print(f"  [{self.name}] '{query_name}' ({qtype}) -> {reply.answers}")
        else:
            print(f"  [{self.name}] NXDOMAIN for '{query_name}'")

        return reply

    @staticmethod
    def _find_domain(name: str) -> str:
        """Return the longest matching key in AUTHORITATIVE_RECORDS."""
        for key in sorted(AUTHORITATIVE_RECORDS.keys(), key=len, reverse=True):
            if name == key or name.endswith("." + key):
                return key
        return name


# ─────────────────────────────────────────────────────────────────────────────
# LOCAL DNS SERVER  (dns.poly.edu)
# Implements BOTH recursive (sequential, left side of Figure 01) and
# iterative (right side of Figure 01) resolution, plus caching.
# ─────────────────────────────────────────────────────────────────────────────

class LocalDNSServer:
    """
    dns.poly.edu  — the local resolver for cis.poly.edu (requesting host).

    Recursive  mode: local server does ALL the work, forwards to root → TLD →
                     authoritative, assembles the final answer, returns it.
    Iterative  mode: local server returns a referral at each step; the
                     requesting host follows the chain itself (simulated here
                     inside resolve_iterative).
    """

    name = "Local DNS Server (dns.poly.edu)"

    def __init__(self, cache_capacity: int = 10):
        self.root_server  = RootDNSServer()
        self.tld_server   = TLDDNSServer()
        self.auth_server  = AuthoritativeDNSServer()
        self.cache        = DNSCache(capacity=cache_capacity)

    # ── RECURSIVE resolution (sequential / left side of Figure 01) ──────────
    def resolve_recursive(self, name: str, qtype: str = "A") -> DNSMessage:
        """
        Steps (matching the numbered arrows on the LEFT diagram):
          1. Requesting host  → local DNS server   (query)
          2. Local DNS server → root DNS server    (query)
          3. Root DNS server  → local DNS server   (NS referral)
          4. Local DNS server → TLD DNS server     (query)
          5. TLD DNS server   → local DNS server   (NS referral)
          6. Local DNS server → auth DNS server    (query)
          7. Auth DNS server  → local DNS server   (answer)
          8. Local DNS server → requesting host    (final answer)

        Caching: result stored; subsequent queries served from cache (step 1→8 short-circuit).
        """
        print(f"\n{'='*65}")
        print(f" RECURSIVE (Sequential) Resolution  —  '{name}'  [{qtype}]")
        print(f"{'='*65}")

        # Step 1: check cache first
        cached = self.cache.get(name)
        if cached is not None:
            print("  [Step 1→8] Cache hit — returning cached records directly.\n")
            reply = DNSMessage()
            reply.set_reply(authoritative=False, recursion_available=True)
            reply.questions = [(name, qtype)]
            reply.num_questions = 1
            for r in cached:
                reply.add_answer(name, qtype, r)
            return reply

        # Step 2: query root server
        print("\n  [Step 2] Local → Root DNS Server")
        q2 = DNSMessage()
        q2.set_query(name, qtype, recursion_desired=True)
        r2 = self.root_server.handle(q2)           # Step 3

        if not r2.authority:
            return self._nxdomain_reply(name, qtype, q2.identification)

        # Step 4: query TLD server
        print("\n  [Step 4] Local → TLD DNS Server")
        q4 = DNSMessage(identification=q2.identification)
        q4.set_query(name, qtype)
        r4 = self.tld_server.handle(q4)            # Step 5

        # Step 6: query authoritative server
        print("\n  [Step 6] Local → Authoritative DNS Server (dns.cs.umass.edu)")
        q6 = DNSMessage(identification=q2.identification)
        q6.set_query(name, qtype)
        r6 = self.auth_server.handle(q6)           # Step 7

        # Cache the result
        records_to_cache = [data for (_, _, data) in r6.answers]
        if records_to_cache:
            self.cache.put(name, records_to_cache)

        # Step 8: return final reply to requesting host
        r6.flags |= FLAGS_RA   # recursion available
        print(f"\n  [Step 8] Local → Requesting Host  (final answer): {r6.answers}")
        return r6

    # ── ITERATIVE resolution (right side of Figure 01) ──────────────────────
    def resolve_iterative(self, name: str, qtype: str = "A") -> DNSMessage:
        """
        In iterative mode the LOCAL SERVER returns referrals and the
        REQUESTING HOST is responsible for following them.
        Steps (matching the numbered arrows on the RIGHT diagram):
          1. Requesting host → local DNS server   (query)
          2. Local → Root                         (query)
          3. Root  → Local                        (NS referral)  ← returns to host
          4. Host  → Auth DNS Server directly     (query, using the NS from step 3/6)
          5. Auth  → TLD  referral                              ← host contacts TLD
          6. TLD   → Local                        (NS referral for authoritative)
          7. Host  → Authoritative DNS Server     (query)
          8. Auth  → Requesting host              (final answer)

        Here we simulate the host following referrals locally.
        Caching: same as recursive; cache checked first.
        """
        print(f"\n{'='*65}")
        print(f" ITERATIVE Resolution  —  '{name}'  [{qtype}]")
        print(f"{'='*65}")

        # Step 1: cache check
        cached = self.cache.get(name)
        if cached is not None:
            print("  [Step 1] Cache hit — returning cached records directly.\n")
            reply = DNSMessage()
            reply.set_reply(authoritative=False)
            reply.questions = [(name, qtype)]
            reply.num_questions = 1
            for r in cached:
                reply.add_answer(name, qtype, r)
            return reply

        ident = random.randint(0, 0xFFFF)

        # Step 2 & 3: host → local → root; root returns NS referral to local → to host
        print("\n  [Steps 2-3] Requesting Host → Local → Root DNS Server (referral)")
        q_root = DNSMessage(identification=ident)
        q_root.set_query(name, qtype)
        r_root = self.root_server.handle(q_root)

        if not r_root.authority:
            return self._nxdomain_reply(name, qtype, ident)

        # Step 4 & 5: host contacts TLD directly (using referral from root)
        print("\n  [Steps 4-5] Requesting Host → TLD DNS Server (referral)")
        q_tld = DNSMessage(identification=ident)
        q_tld.set_query(name, qtype)
        r_tld = self.tld_server.handle(q_tld)

        # Steps 6-8: host contacts authoritative server
        print("\n  [Steps 6-8] Requesting Host → Authoritative DNS Server (final answer)")
        q_auth = DNSMessage(identification=ident)
        q_auth.set_query(name, qtype)
        r_auth = self.auth_server.handle(q_auth)

        # Cache result
        records_to_cache = [data for (_, _, data) in r_auth.answers]
        if records_to_cache:
            self.cache.put(name, records_to_cache)

        print(f"\n  [Step 8] Authoritative → Requesting Host (final answer): {r_auth.answers}")
        return r_auth

    # ── helpers ──────────────────────────────────────────────────────────────
    @staticmethod
    def _nxdomain_reply(name, qtype, ident) -> DNSMessage:
        r = DNSMessage(identification=ident)
        r.questions = [(name, qtype)]
        r.num_questions = 1
        r.set_reply()
        print(f"  NXDOMAIN: '{name}' could not be resolved.")
        return r


# ─────────────────────────────────────────────────────────────────────────────
# OUTPUT FORMATTER  (matches the sample run format shown in the assignment)
# ─────────────────────────────────────────────────────────────────────────────

def print_dns_info(domain: str, reply: DNSMessage):
    """
    Print DNS information in the format shown in Image 3 (sample run).

    google.com/64.233.167.99
    -- DNS INFORMATION --
    A: 64.233.187.99, 72.14.207.99, 64.233.167.99
    NS: ns4.google.com., ns1.google.com., ...
    MX: 10 smtp4.google.com., ...
    """
    # Collect A records from the reply's answers
    a_records = [data for (_, rtype, data) in reply.answers if rtype == "A"]

    # For a complete DNS info display we also pull directly from the authoritative DB
    auth_recs = {}
    for key in sorted(AUTHORITATIVE_RECORDS.keys(), key=len, reverse=True):
        if domain == key or domain.endswith("." + key):
            auth_recs = AUTHORITATIVE_RECORDS[key]
            break

    print(f"\n{domain}/{a_records[0] if a_records else 'N/A'}")
    print("-- DNS INFORMATION --")

    # A records
    all_a = auth_recs.get("A", a_records)
    print("A: " + ", ".join(str(r) for r in all_a))

    # NS records
    ns_list = auth_recs.get("NS", [])
    if ns_list:
        print("NS: " + ", ".join(ns + "." for ns in ns_list))

    # MX records
    mx_list = auth_recs.get("MX", [])
    if mx_list:
        mx_str = ", ".join(f"{prio} {host}." for prio, host in mx_list)
        print("MX: " + mx_str)
    print()


# ─────────────────────────────────────────────────────────────────────────────
# DEMO / MAIN
# ─────────────────────────────────────────────────────────────────────────────

def run_demo():
    local_dns = LocalDNSServer(cache_capacity=5)   # small cap to show auto-flush

    # ── Demo 1: Recursive resolution for google.com (matching the sample run) ─
    print("\n" + "█"*65)
    print(" DEMO 1: Recursive (Sequential) — google.com  [A record]")
    print("█"*65)
    reply = local_dns.resolve_recursive("google.com", "A")
    print_dns_info("google.com", reply)

    # ── Demo 2: Same query again → should be served from cache ───────────────
    print("\n" + "█"*65)
    print(" DEMO 2: Recursive — google.com (2nd request, should use cache)")
    print("█"*65)
    reply2 = local_dns.resolve_recursive("google.com", "A")
    print_dns_info("google.com", reply2)

    # ── Demo 3: Iterative resolution for amazon.com ──────────────────────────
    print("\n" + "█"*65)
    print(" DEMO 3: Iterative — amazon.com  [A record]")
    print("█"*65)
    reply3 = local_dns.resolve_iterative("amazon.com", "A")
    print_dns_info("amazon.com", reply3)

    # ── Demo 4: Iterative resolution for facebook.com ────────────────────────
    print("\n" + "█"*65)
    print(" DEMO 4: Iterative — facebook.com  [A record]")
    print("█"*65)
    reply4 = local_dns.resolve_iterative("facebook.com", "A")
    print_dns_info("facebook.com", reply4)

    # ── Demo 5: Recursive for wikipedia.org — test .org TLD ──────────────────
    print("\n" + "█"*65)
    print(" DEMO 5: Recursive — wikipedia.org  [A record]")
    print("█"*65)
    reply5 = local_dns.resolve_recursive("wikipedia.org", "A")
    print_dns_info("wikipedia.org", reply5)

    # ── Demo 6: Cache-full trigger (cache capacity = 5, we now have 4 entries)─
    print("\n" + "█"*65)
    print(" DEMO 6: Recursive — microsoft.com  [A record]  (triggers cache flush)")
    print("█"*65)
    reply6 = local_dns.resolve_recursive("microsoft.com", "A")
    print_dns_info("microsoft.com", reply6)

    # ── Demo 7: Show current cache state ─────────────────────────────────────
    print("\n" + "═"*65)
    print(" CURRENT CACHE STATE (dns.poly.edu local resolver)")
    print("═"*65)
    local_dns.cache.show()

    # ── Demo 8: Iterative — gaia.cs.umass.edu (as shown in Figure 01) ────────
    print("\n" + "█"*65)
    print(" DEMO 8: Iterative — gaia.cs.umass.edu  [A record]")
    print("█"*65)
    reply8 = local_dns.resolve_iterative("gaia.cs.umass.edu", "A")
    print_dns_info("gaia.cs.umass.edu", reply8)

    # ── Demo 9: DNS message binary header display ─────────────────────────────
    print("\n" + "═"*65)
    print(" DNS MESSAGE FORMAT DEMO  (16-bit identification + 16-bit flags)")
    print("═"*65)
    sample_query = DNSMessage()
    sample_query.set_query("google.com", "A", recursion_desired=True)
    sample_query.num_questions = 1

    sample_reply = DNSMessage(identification=sample_query.identification)
    sample_reply.set_reply(authoritative=True, recursion_available=True)
    sample_reply.questions = [("google.com", "A")]
    sample_reply.num_questions = 1
    sample_reply.add_answer("google.com", "A", "64.233.167.99")
    sample_reply.add_authority("google.com", "NS", "ns1.google.com")

    print(f"\n  Query  hex header : {sample_query.encode().hex()}")
    print(f"  Query  object     : {sample_query}")
    print(f"\n  Reply  hex header : {sample_reply.encode().hex()}")
    print(f"  Reply  object     : {sample_reply}")
    print(f"\n  Identification field  : 0x{sample_query.identification:04X}  "
          f"(same in query & reply: {sample_query.identification == sample_reply.identification})")
    print(f"  Flags — QR (reply bit): {'1 (REPLY)' if sample_reply.is_reply() else '0 (QUERY)'}")
    print(f"  Flags — RD            : {'1' if sample_query.recursion_desired() else '0'}")
    print(f"  Flags — AA            : {'1' if sample_reply.is_authoritative() else '0'}")
    print(f"  Flags — RA            : {'1' if (sample_reply.flags & FLAGS_RA) else '0'}")
    print()


# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    run_demo()
