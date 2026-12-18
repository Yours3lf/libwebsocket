#pragma once

#include "libsocket/Socket.h"
#include "libsocket/EventWait.h"
#include "WebsocketMessage.h"
#include "TLSutil.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <chrono>
#include <thread>
#include <memory>
#include <mutex>
#include <cctype>

#ifdef Z_SOLO
#error "Z_SOLO defined, but we use standard malloc"
#endif
#include "zlib/zlib.h"

// Outgoing data frames are split at this size (RFC 6455 section 5.4). 64KiB is
// the largest payload many intermediaries accept as a single frame.
static const uint32_t kMaxFramePayload = 64u * 1024u;
// Reassembled message cap. Media blobs in Media.h run about 2-3MB, so 16MiB
// leaves room for that payload plus the binary envelope.
static const uint32_t kMaxMessageBytes = 16u * 1024u * 1024u;
// Unsent bytes one connection may hold. A peer that stopped reading kept every
// later message in memory without a limit; past this the connection closes.
static const size_t kMaxPendingSendBytes = 32u * 1024u * 1024u;
// HTTP upgrade request cap. A browser handshake is a few hundred bytes.
static const uint32_t kMaxHandshakeBytes = 16u * 1024u;
// Reads the upgrade request may take. A client writes it at once, so it comes in one TLS record or two, which a slow
// link brings in a few TCP segments: at the smallest segment (536 bytes) a request of kMaxHandshakeBytes is 31. Sent a
// byte at a time instead (a record or a segment each), it took up to kMaxHandshakeBytes reads, each a wait and a read
// on a handshake thread: about ten times what the TLS handshake costs (review gateway-4-3, L4).
static const uint32_t kMaxHandshakeReads = 64;
// TLS records the upgrade request may come in, KeyUpdates and empty records among them: as many as its reads. A read
// went through up to four records (TLSsession::kSocketReadsPerReceive), each a KeyUpdate that costs a key derivation
// and, asked for one back, a write: about 250 of them before the request was refused (review gateway-4-4, M1).
static const uint32_t kMaxHandshakeRecords = 64;
// Bytes pulled from the socket on one readable event.
static const uint32_t kReadChunkBytes = 16u * 1024u;
// How long one handshake (TLS, the HTTP request, and the reply) may take in all, unless the owner sets another
// time (websocketServer::setHandshakeTimeoutMs).
static const int kHandshakeTimeoutMs = 10000;
// RFC 6455 section 7.1.1: after sending Close, wait for the peer Close. Also how long a close that does not wait for
// the peer (websocketConnection::beginDrain) may wait to send what was queued before it.
static const int kCloseHandshakeTimeoutMs = 5000;
// What a clean close reads and drops at most before it closes the socket (websocketConnection::close).
static const size_t kCloseDiscardBytes = 64u * 1024u;
// What a draining connection may hold unsent (pendingOut, past what the socket took): more, and it ends at once
// (websocketServer::closeConnection). Not a charge.
static const size_t kMaxDrainUnsentBytes = 64u * 1024u;
// Idle time before the server sends a Ping, and the time allowed for a Pong.
static const int kKeepaliveIntervalMs = 30000;
// A buffer emptied while it holds more than this goes back to the allocator. One message near the cap (an
// upload, or a small frame that inflated to it) left its buffers at that size for the connection's life.
static const size_t kKeepBufferBytes = 64u * 1024u;
// Not a wire code. Local close finished; the app already requested it, so the
// server removes the slot without a second FRAME_CLOSE.
static const int kCloseQuiet = -6;

// RFC 6455 section 7.4.1 status codes we send.
static const uint16_t kCloseNormal = 1000;       // normal closure
static const uint16_t kCloseGoingAway = 1001;    // endpoint going away (missed pong)
static const uint16_t kCloseProtocol = 1002;     // protocol error
static const uint16_t kCloseBadPayload = 1007;   // invalid UTF-8 text, or close reason
static const uint16_t kClosePolicy = 1008;       // policy violation (peer not reading)
static const uint16_t kCloseTooBig = 1009;       // message too big
// RFC 6455 section 7.4.1: must not appear in a Close frame on the wire.
static const uint16_t kCloseReserved = 1004;
static const uint16_t kCloseNoStatus = 1005;
static const uint16_t kCloseAbnormal = 1006;
static const uint16_t kCloseTlsFailure = 1015;
// 1016-2999 are reserved for future library codes. 3000+ is the private range.
static const uint16_t kCloseLibraryStart = 1016;
static const uint16_t kClosePrivateStart = 3000;

static void freeDeflateStream(z_stream* stream)
{
    if (!stream)
        return;
    deflateEnd(stream);
    free(stream);
}

static void freeInflateStream(z_stream* stream)
{
    if (!stream)
        return;
    inflateEnd(stream);
    free(stream);
}

// Gives an emptied buffer's memory back when it is over kKeepBufferBytes; a smaller one is kept for reuse.
static void releaseIfLarge(std::vector<char>& buf)
{
    if (buf.capacity() > kKeepBufferBytes)
        std::vector<char>().swap(buf);
}

static bool isValidUtf8(const char* data, size_t len)
{
    size_t i = 0;
    while (i < len)
    {
        // Eight ASCII bytes at a time: the app's text is JSON, nearly all of it ASCII. A byte at a time, a 2.4 KB
        // batch of requests cost about 6 us more than the same bytes sent as binary (-O2, hardening 4d).
        if (len - i >= 8)
        {
            uint64_t eight;
            memcpy(&eight, data + i, sizeof(eight));
            if ((eight & 0x8080808080808080ull) == 0)
            {
                i += 8;
                continue;
            }
        }
        unsigned char c = (unsigned char)data[i];
        size_t need = 0;
        if (c <= 0x7F)
        {
            i++;
            continue;
        }
        else if ((c & 0xE0) == 0xC0)
        {
            if (c < 0xC2)
                return false;
            need = 2;
        }
        else if ((c & 0xF0) == 0xE0)
            need = 3;
        else if ((c & 0xF8) == 0xF0)
        {
            if (c > 0xF4)
                return false;
            need = 4;
        }
        else
            return false;

        if (i + need > len)
            return false;
        for (size_t j = 1; j < need; ++j)
        {
            if (((unsigned char)data[i + j] & 0xC0) != 0x80)
                return false;
        }
        if (need == 3)
        {
            unsigned char c1 = (unsigned char)data[i + 1];
            if (c == 0xE0 && c1 < 0xA0)
                return false;
            if (c == 0xED && c1 >= 0xA0)
                return false;
        }
        if (need == 4)
        {
            unsigned char c1 = (unsigned char)data[i + 1];
            if (c == 0xF0 && c1 < 0x90)
                return false;
            if (c == 0xF4 && c1 >= 0x90)
                return false;
        }
        i += need;
    }
    return true;
}

static std::string asciiLower(const std::string& in)
{
    std::string out = in;
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = (char)tolower((unsigned char)out[i]);
    return out;
}

static std::string trimWs(const std::string& in)
{
    size_t b = 0;
    while (b < in.size() && (in[b] == ' ' || in[b] == '\t'))
        b++;
    size_t e = in.size();
    while (e > b && (in[e - 1] == ' ' || in[e - 1] == '\t' || in[e - 1] == '\r'))
        e--;
    return in.substr(b, e - b);
}

static bool headerTokenHas(const std::string& value, const char* token)
{
    std::string lower = asciiLower(value);
    std::string want = asciiLower(token);
    size_t pos = 0;
    while (pos < lower.size())
    {
        size_t comma = lower.find(',', pos);
        if (comma == std::string::npos)
            comma = lower.size();
        if (trimWs(lower.substr(pos, comma - pos)) == want)
            return true;
        pos = comma + 1;
    }
    return false;
}

static void splitHeader(const std::string& header, std::vector<std::string>& lines)
{
    std::string copy = header;
    std::string delimiter = "\r\n";
    size_t pos = 0;
    while ((pos = copy.find(delimiter)) != std::string::npos)
    {
        std::string line = copy.substr(0, pos);
        lines.push_back(line);
        copy = copy.substr(pos + 2, std::string::npos);
    }
}

static std::string getHandshakeResponseKey(const std::string& webSocketKey)
{
#ifdef _WIN32
    HCRYPTPROV cryptoProvider = 0;
    CryptAcquireContext(&cryptoProvider,
        NULL,
        NULL,
        PROV_RSA_FULL,
        CRYPT_VERIFYCONTEXT);

    HCRYPTHASH hashProvider = 0;
    CryptCreateHash(cryptoProvider, CALG_SHA1, 0, 0, &hashProvider);

    CryptHashData(hashProvider, (const uint8_t*)webSocketKey.data(), webSocketKey.length(), 0);

    DWORD hashSize = 0;
    DWORD hashSizeBytes = sizeof(hashSize);
    CryptGetHashParam(hashProvider, HP_HASHSIZE, (BYTE*)&hashSize, &hashSizeBytes, 0);

    std::vector<uint8_t> hashBytes(hashSize);
    DWORD hashBytesSize = hashSize;
    CryptGetHashParam(hashProvider, HP_HASHVAL, hashBytes.data(), &hashBytesSize, 0);

    std::vector<char> hashStrBuf(32);
    DWORD hashStrBufLen = 32;
    CryptBinaryToStringA(hashBytes.data(), hashBytesSize, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, hashStrBuf.data(), &hashStrBufLen);

    CryptReleaseContext(cryptoProvider, 0);
    CryptDestroyHash(hashProvider);

    return std::string(hashStrBuf.data());
#else
    // SHA1(..., nullptr) writes a process-wide static buffer and races the handshake threads.
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1((const unsigned char*)webSocketKey.data(), webSocketKey.length(), hash);

    BIO* b64 = BIO_new(BIO_f_base64());
    BIO* bmem = BIO_new(BIO_s_mem());
    b64 = BIO_push(b64, bmem);
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_write(b64, hash, SHA_DIGEST_LENGTH);
    BIO_flush(b64);
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(b64, &bptr);
    std::string out(bptr->data, bptr->length);
    BIO_free_all(b64);
    return out;
#endif
}

/**
Websocket Frame format:

0                   1                   2                   3
0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-------+-+-------------+-------------------------------+
|F|R|R|R| opcode|M| Payload len |    Extended payload length    |
|I|S|S|S|  (4)  |A|     (7)     |             (16/64)           |
|N|V|V|V|       |S|             |   (if payload len==126/127)   |
| |1|2|3|       |K|             |                               |
+-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - - +
|     Extended payload length continued, if payload len == 127  |
+ - - - - - - - - - - - - - - - +-------------------------------+
|                               |Masking-key, if MASK set to 1  |
+-------------------------------+-------------------------------+
| Masking-key (continued)       |          Payload Data         |
+-------------------------------- - - - - - - - - - - - - - - - +
:                     Payload Data continued ...                :
+ - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - +
|                     Payload Data continued ...                |
+---------------------------------------------------------------+
**/
union websocketHeader
{
    uint16_t _data;
    struct
    {
        union
        {
            uint8_t _second;
            struct
            {
                uint8_t opcode : 4;
                bool rsv3 : 1;
                bool rsv2 : 1;
                bool rsv1 : 1;
                bool fin : 1;
            };
        };
        union
        {
            uint8_t _first;
            struct
            {
                uint8_t payloadLen : 7;
                bool masked : 1;
            };
        };
    };
};
static_assert(sizeof(websocketHeader) == 2, "websocket header is two bytes on the wire");

static bool parseWindowBits(const std::string& raw, int& bits)
{
    if (raw.empty())
    {
        bits = 15;
        return true;
    }
    if (raw.size() > 2)
        return false;
    int v = 0;
    for (size_t i = 0; i < raw.size(); ++i)
    {
        if (raw[i] < '0' || raw[i] > '9')
            return false;
        v = v * 10 + (raw[i] - '0');
    }
    if (v < 8 || v > 15)
        return false;
    bits = v;
    return true;
}

// A receive budget (websocketServer::setReceiveBudget, setConnectionReceiveBudget): bytes that the connections
// drawing on it may read at once (the burst) and then each second (the rate). Every byte read is charged as it is
// read, frame headers too, with a little for each frame parsed, and a compressed message pays for its inflating
// beyond that (websocketConnection::kDynamicBlockChargeBytes and the rest). A connection whose budget is used up is
// left unread until it is back. Several connections can draw on one budget, so an
// owner can hold all of one user's sockets to one, however many the user opens: a budget of each socket's own came
// back whole with every new socket. With a rate of 0 it is an allowance that never refills.
class websocketReceiveBudget
{
public:
    // Values past 2^40 are taken as 2^40, which keeps the refill inside 64 bits.
    websocketReceiveBudget(uint64_t burstBytes, uint64_t bytesPerSecond)
        : burst((int64_t)std::min(burstBytes, kMost))
        , rate((int64_t)std::min(bytesPerSecond, kMost))
        , credit((int64_t)std::min(burstBytes, kMost))
        , stamp(std::chrono::steady_clock::now())
    {
    }

    websocketReceiveBudget(const websocketReceiveBudget&) = delete;
    websocketReceiveBudget& operator=(const websocketReceiveBudget&) = delete;

    // Takes a message's bytes. True when that used the credit up: the connection then waits until left().
    bool spend(size_t bytes)
    {
        std::lock_guard<std::mutex> guard(mutex);
        refillLocked(std::chrono::steady_clock::now());
        const uint64_t taken = std::min((uint64_t)bytes, kMost);
        credit -= (int64_t)taken;
        spentBytes += taken;
        return credit < 0;
    }

    // Everything spent from this budget so far.
    uint64_t spent()
    {
        std::lock_guard<std::mutex> guard(mutex);
        return spentBytes;
    }

    // The credit as of now: below zero while the budget is used up.
    int64_t available(std::chrono::steady_clock::time_point now)
    {
        std::lock_guard<std::mutex> guard(mutex);
        refillLocked(now);
        return credit;
    }

    bool left(std::chrono::steady_clock::time_point now)
    {
        return available(now) >= 0;
    }

    // The whole burst is back: the budget is as good as a new one, so an owner that keeps budgets past their
    // connections can let this one go.
    bool full(std::chrono::steady_clock::time_point now)
    {
        return available(now) >= burst;
    }

private:
    static constexpr uint64_t kMost = 1ull << 40;
    std::mutex mutex;
    const int64_t burst;
    const int64_t rate;
    int64_t credit;
    uint64_t spentBytes = 0;
    // Thousandths of a byte earned and not yet added: frequent calls at a low rate refilled nothing.
    int64_t carry = 0;
    std::chrono::steady_clock::time_point stamp;

    void refillLocked(std::chrono::steady_clock::time_point now)
    {
        int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - stamp).count();
        if (ms <= 0)
            return;
        stamp += std::chrono::milliseconds(ms);
        // An hour refills any budget this library is given; the cap keeps the product inside 64 bits.
        if (ms > 3600000)
            ms = 3600000;
        const int64_t earned = rate * ms + carry;
        carry = earned % 1000;
        credit = std::min(burst, credit + earned / 1000);
        if (credit == burst)
            carry = 0;
    }
};

// One server's traffic since it was made (websocketServer::traffic()), for its owner to read and export. Relaxed
// atomics, each added to where the bytes move, with no lock or allocation of its own; a reader's snapshot may be a
// moment old. The receive side's, the send side's and the handshakes' counters sit on cache lines of their own.
struct websocketTraffic
{
    // Handshake time in log2 microseconds: bucket 0 is under 1 us, bucket b is [2^(b-1), 2^b) us, and the last
    // holds everything slower too.
    static constexpr uint32_t kHandshakeBuckets = 28;
    // Send queue depth at each push, log2: bucket b holds depths in [2^b, 2^(b+1)), the last everything deeper.
    static constexpr uint32_t kQueueDepthBuckets = 16;

    // Bytes read from the sockets after TLS (WebSocket frames, headers included), and the compressed messages'
    // bytes before and after inflating.
    alignas(64) std::atomic<uint64_t> bytesIn{0};
    std::atomic<uint64_t> inflateIn{0};
    std::atomic<uint64_t> inflateOut{0};
    // Bytes written to the sockets before TLS, the messages sent compressed before and after deflating, and sends
    // dropped because their connection was gone: the send thread's.
    alignas(64) std::atomic<uint64_t> bytesOut{0};
    std::atomic<uint64_t> deflateIn{0};
    std::atomic<uint64_t> deflateOut{0};
    std::atomic<uint64_t> sendsDropped{0};
    // The send queue's depth at each push: the pushing thread's (the app's forward loop), on lines of their own, so
    // it and the send thread do not take one line from each other at every message.
    alignas(64) std::atomic<uint64_t> queueDepthSum{0};
    std::atomic<uint64_t> queueDepth[kQueueDepthBuckets]{};
    // Upgrades that finished and that failed, TLS and WebSocket together, and how long the finished ones took.
    alignas(64) std::atomic<uint64_t> handshakesOk{0};
    std::atomic<uint64_t> handshakesFailed{0};
    std::atomic<uint64_t> handshakeMicrosSum{0};
    std::atomic<uint64_t> handshakeMicros[kHandshakeBuckets]{};

    static uint32_t handshakeBucket(uint64_t micros)
    {
        uint32_t bucket = 0;
        while (micros != 0 && bucket + 1 < kHandshakeBuckets)
        {
            micros >>= 1;
            ++bucket;
        }
        return bucket;
    }

    static uint32_t queueDepthBucket(uint64_t depth)
    {
        uint32_t bucket = 0;
        while (depth > 1 && bucket + 1 < kQueueDepthBuckets)
        {
            depth >>= 1;
            ++bucket;
        }
        return bucket;
    }
};

class websocketConnection
{
    class socket s;
    TLSsession tlsSession;
    bool useTlsFlag = false;
    // The server's traffic counters, or null (a connection made outside a server counts nothing).
    websocketTraffic* traffic = nullptr;

    std::vector<char> readBuf;
    size_t readPos = 0;
    std::vector<char> pendingOut;
    // Bytes at the front of pendingOut already sent. Erasing them after every partial
    // send moved the whole backlog each time; the sent prefix goes once it is half.
    size_t pendingOutHead = 0;

    bool assembling = false;
    frameType assembleType = FRAME_TEXT;
    bool assembleCompressed = false;
    std::vector<char> assembleBuf;
    // The message being assembled: its frames' bytes as read (headers and payload), charged as they were read, and
    // what inflating it has cost beyond them and what of that is charged so far (inflateMessage).
    size_t messageWireBytes = 0;
    size_t messageExtraDue = 0;
    size_t messageExtraCharged = 0;
    // Where inflating the message stopped: input taken, output made.
    size_t inflateTaken = 0;
    size_t inflateMade = 0;
    // Bytes read and frames parsed in this pump, charged as one before it returns (the budget's lock once a pump,
    // not once a frame).
    size_t unchargedBytes = 0;
    // The TLS session's counts of what it read from the socket when the last read was charged (readCharge).
    TLSsession::ReadCounts tlsReadSeen;

    bool enableDeflate = false;
    bool compressorStream = true;
    bool deCompressorStream = true;
    // zlib windowBits 15 is a 32KB window, the RFC 7692 default.
    int compressorBits = 15;
    int deCompressorBits = 15;
    // Below this, deflate often grows the payload or saves too little to be worth it.
    static constexpr uint32_t minBufferSizeForCompression = 256;
    std::unique_ptr<z_stream, void(*)(z_stream*)> compressor{nullptr, freeDeflateStream};
    std::unique_ptr<z_stream, void(*)(z_stream*)> deCompressor{nullptr, freeInflateStream};
    // Level 3 (round 6g). The stream is kept between messages, so each message is matched against the window of the
    // ones before it: at level 9, whose match search follows chains up to 4,096 long, a 419-byte list page took
    // 110-237 us after 32 to 320 others on one connection, against 5.5-8.4 us at level 3, for one byte more.
    static constexpr int compressionLevel = 3;

public:
    // The level each message is deflated at (round 6g). Code that depends on that can test for this name.
    static constexpr int kDeflateLevel = compressionLevel;

private:
    std::vector<char> compressionBuf;
    std::vector<char> deCompressionBuf;

    std::string url;
    std::string host;
    std::string origin;
    std::vector<std::string> subprotocols;
    std::vector<std::string> allowedOrigins;

    uint32_t maxFramePayload = kMaxFramePayload;
    // Atomic: the receive thread reads it while the owner raises it, for example
    // once a connection has authenticated.
    std::atomic<uint32_t> maxMessageBytes{kMaxMessageBytes};
    // Caps on one text and on one binary message, after inflation; 0 leaves maxMessageBytes alone. The server
    // sets them for every connection (websocketServer::setMaxMessageBytesByType).
    std::atomic<uint32_t> maxTextBytes{0};
    std::atomic<uint32_t> maxBinaryBytes{0};

    bool closeFrameSent = false;
    bool localClose = false;
    bool sawPeerClose = false;
    // The read side ended: end of stream or a read error. Nothing more can arrive, a Close
    // reply or the rest of a frame included.
    bool readEnded = false;
    std::chrono::steady_clock::time_point closeDeadline{};
    std::chrono::steady_clock::time_point lastActivity = std::chrono::steady_clock::now();
    std::chrono::steady_clock::time_point pingSent{};
    bool awaitingPong = false;
    // The latest Ping's payload, when it came while earlier bytes were still unsent. Its Pong goes once they
    // are out (RFC 6455 section 5.5.3 lets one Pong answer only the latest Ping), so a peer that sends Pings
    // and never reads holds one Pong here instead of a queue that grows with every Ping.
    bool pongWaiting = false;
    std::vector<char> pongPayload;
    // The server stopped reading this connection until the app catches up (websocketServer::setMaxUndelivered),
    // or until its receive credit is back.
    bool readPaused = false;
    // While paused, this connection's place in its budget's line (websocketServer::parkLocked): a turn is given to
    // the lowest first. 0 while it is in no line. Under the server's connectionsMutex.
    uint64_t parkTicket = 0;
    // Its line gave it a turn that it has not taken yet; it keeps its place meanwhile. Under connectionsMutex.
    bool lineTurn = false;
    // This side ends the connection without waiting for the peer (websocketServer::closeConnection with clean
    // false): nothing more is read, and it has left its receive budget. sendsQueued: the frames the app queued for it
    // before the close have reached it, so it ends once they are out.
    bool draining = false;
    bool sendsQueued = false;
    // The receive budget came from the owner (websocketServer::setConnectionReceiveBudget), not from the server's
    // startup setting: a drain counts against it (websocketServer::beginDrainLocked).
    bool budgetFromOwner = false;
    // A draining connection's unsent bytes at the timer pass before: one that has not sent any since ends
    // (drainStalled). SIZE_MAX while none was seen.
    size_t drainUnsentSeen = SIZE_MAX;

    // When the unfinished message's first bytes came; zero while none is unfinished (setArrival).
    std::chrono::steady_clock::time_point messageSince{};
    // Off unless the owner sets them (websocketServer::setMessageArrival).
    int arrivalGraceMs = 0;
    uint32_t minArrivalBytesPerSec = 0;
    // The budget this connection's messages draw on (websocketReceiveBudget); none when null. Set on the handshake
    // thread before the connection is published, then read and replaced only on the receive thread.
    std::shared_ptr<websocketReceiveBudget> receiveBudget;

    const static std::string magicString;

    // Drops the parsed prefix once all of it is parsed, or once it is at least half the buffer. Erasing it
    // after every frame moved the rest of the buffer once per frame.
    void compactRead()
    {
        if (readPos == 0)
            return;
        if (readPos >= readBuf.size())
        {
            readBuf.clear();
            readPos = 0;
            releaseIfLarge(readBuf);
            return;
        }
        if (readPos * 2 < readBuf.size())
            return;
        readBuf.erase(readBuf.begin(), readBuf.begin() + readPos);
        readPos = 0;
        // A large frame was parsed and a few bytes of the next one follow it: they move to a buffer of their size.
        if (readBuf.capacity() > kKeepBufferBytes && readBuf.size() <= kKeepBufferBytes)
            std::vector<char>(readBuf.begin(), readBuf.end()).swap(readBuf);
    }

    // parseOne's answer while the buffer holds no whole frame: notes when the unfinished message began.
    int incomplete()
    {
        if (!assembling && buffered() == 0)
            messageSince = {};
        else if (messageSince == std::chrono::steady_clock::time_point{})
            messageSince = std::chrono::steady_clock::now();
        return 0;
    }

    size_t buffered() const
    {
        return readBuf.size() - readPos;
    }

    int recvSome(char* buf, int len, bool useTLS)
    {
        if (useTLS)
            return tlsSession.receiveMessage(buf, len, true);
        return s.receive(buf, len, true);
    }

    int sendSome(const char* buf, int len, bool useTLS)
    {
        const int n = useTLS ? tlsSession.sendMessage(buf, len) : s.send(buf, len);
        if (traffic && n > 0)
            traffic->bytesOut.fetch_add((uint64_t)n, std::memory_order_relaxed);
        return n;
    }

    int pullBytes(bool useTLS)
    {
        if (!s.isValid())
            return socket::kPeerClosed;

        // Reads into the buffer's tail, without a chunk allocated for every read.
        const size_t had = readBuf.size();
        readBuf.resize(had + kReadChunkBytes);
        int n = recvSome(readBuf.data() + had, (int)kReadChunkBytes, useTLS);
        readBuf.resize(had + (n > 0 ? (size_t)n : 0));
        if (traffic && n > 0)
            traffic->bytesIn.fetch_add((uint64_t)n, std::memory_order_relaxed);
        if (n == socket::kWouldBlock || n == 0)
            return 0;
        if (n < 0)
        {
            readEnded = true;
            return n;
        }
        // Bytes of a frame still arriving show the peer is alive. Only whole frames counted: a large message on a
        // slow uplink outlasted the keepalive interval, and its Pong could only come after it.
        lastActivity = std::chrono::steady_clock::now();
        awaitingPong = false;
        return n;
    }

    // What a read that gave n bytes costs the receive budget (review gateway-4-3, H1): the bytes the socket gave it,
    // and at least kReadChargeBytes, a turn's own cost. A plain read that took nothing costs nothing (a socket the
    // wait reports readable has bytes or its end); a TLS read is charged even then, as one can wait to send what
    // OpenSSL owes the peer, such as the KeyUpdate it asked for, and be a turn each time the socket is readable. With
    // TLS the bytes are the session's: whole records, their headers, padding and tags, and records with nothing for
    // the reader, such as empty ones; each record that began in the read costs at least kReadChargeBytes too, and
    // each KeyUpdate kKeyUpdateChargeBytes more. They are never fewer than the bytes the reads return: charging a
    // read's plaintext as well charged a record that came in two reads twice, once as the part the first read took
    // and once as what the second returned.
    size_t readCharge(int n, bool useTLS)
    {
        size_t took = n > 0 ? (size_t)n : 0;
        size_t least = kReadChargeBytes;
        size_t keyUpdates = 0;
        if (useTLS)
        {
            const TLSsession::ReadCounts now = tlsSession.readCounts();
            // Counts below the ones seen belong to another session (none moves under a connection today): its whole
            // count is charged, where the difference wrapped and took 2^40 from a budget (review gateway-4-4, n1).
            if (now.bytes < tlsReadSeen.bytes || now.records < tlsReadSeen.records ||
                now.keyUpdates < tlsReadSeen.keyUpdates)
                tlsReadSeen = TLSsession::ReadCounts{};
            took = (size_t)(now.bytes - tlsReadSeen.bytes);
            least = kReadChargeBytes * std::max<size_t>((size_t)(now.records - tlsReadSeen.records), 1);
            keyUpdates = (size_t)(now.keyUpdates - tlsReadSeen.keyUpdates);
            tlsReadSeen = now;
        }
        else if (took == 0)
            return 0;
        return std::max(took, least) + keyUpdates * kKeyUpdateChargeBytes;
    }

    void writeFrame(std::vector<char>& out, bool fin, bool rsv1, uint8_t opcode, const char* data, size_t len)
    {
        websocketHeader h = {};
        h.fin = fin;
        h.rsv1 = rsv1;
        h.opcode = opcode;
        h.masked = false; // server frames are not masked
        if (len < 126)
            h.payloadLen = (uint8_t)len;
        else if (len <= 65535)
            h.payloadLen = 126;
        else
            h.payloadLen = 127;

        setRawData(out, &h);
        if (h.payloadLen == 126)
        {
            uint16_t extended = swapEndianness((uint16_t)len);
            setRawData(out, &extended);
        }
        else if (h.payloadLen == 127)
        {
            uint64_t extended = swapEndianness((uint64_t)len);
            setRawData(out, &extended);
        }
        if (data && len)
            setRawData(out, data, (uint32_t)len);
    }

    int flushPendingSend(bool useTLS)
    {
        while (pendingOutHead < pendingOut.size())
        {
            int n = sendSome(pendingOut.data() + pendingOutHead, (int)(pendingOut.size() - pendingOutHead), useTLS);
            if (n == socket::kWouldBlock)
            {
                if (pendingOutHead * 2 >= pendingOut.size())
                {
                    pendingOut.erase(pendingOut.begin(), pendingOut.begin() + (std::ptrdiff_t)pendingOutHead);
                    pendingOutHead = 0;
                }
                return socket::kWouldBlock;
            }
            if (n < 0)
                return n;
            if (n == 0)
                return -1;
            pendingOutHead += (size_t)n;
        }
        pendingOut.clear();
        pendingOutHead = 0;
        releaseIfLarge(pendingOut);
        // The waiting Pong goes once everything before it is out. Nothing goes after a Close frame.
        if (pongWaiting && !closeFrameSent)
        {
            pongWaiting = false;
            writeFrame(pendingOut, true, false, FRAME_PONG, pongPayload.data(), pongPayload.size());
            return flushPendingSend(useTLS);
        }
        return 0;
    }

    int queueFrame(bool fin, bool rsv1, uint8_t opcode, const char* data, size_t len, bool useTLS)
    {
        writeFrame(pendingOut, fin, rsv1, opcode, data, len);
        return flushPendingSend(useTLS);
    }

    int sendCloseFrame(uint16_t code, bool useTLS)
    {
        if (closeFrameSent || !s.isValid())
            return 0;
        uint16_t codeBE = swapEndianness(code);
        std::vector<char> body;
        setRawData(body, &codeBE);
        closeFrameSent = true;
        return queueFrame(true, false, FRAME_CLOSE, body.data(), body.size(), useTLS);
    }

    int fail(uint16_t code, bool useTLS)
    {
        std::cerr << "Websocket protocol close " << code << std::endl;
        sendCloseFrame(code, useTLS);
        return -2;
    }

    bool need(size_t n) const
    {
        return buffered() >= n;
    }

    // The cap on one whole message of this type: maxMessageBytes, or the type's cap when that is lower.
    uint32_t messageCap(frameType type) const
    {
        const uint32_t all = maxMessageBytes.load();
        const uint32_t typed = type == FRAME_TEXT ? maxTextBytes.load() : type == FRAME_BINARY ? maxBinaryBytes.load() : 0;
        return typed != 0 && typed < all ? typed : all;
    }

    // The cap on the bytes of the message being assembled: compressed, the message cap (inflating is held to the
    // type's cap); uncompressed, its type's cap.
    uint32_t assembleCap() const
    {
        return assembleCompressed ? maxMessageBytes.load() : messageCap(assembleType);
    }

    // inflateMessage's answers for a message it refuses: one that inflates past its cap (messageCap), one that takes
    // far more input than it gives output, and one whose charge passes its cap and an eighth (below).
    static constexpr int kInflateTooBig = -2;
    static constexpr int kInflateLopsided = -3;
    static constexpr int kInflateCostly = -4;
    // inflateMessage gives zlib a message this many bytes at a time, one TLS record's worth, and has it stop at every
    // block's end (Z_BLOCK): the charge and the rules below run at each stop.
    static constexpr size_t kInflateSliceBytes = 16u * 1024u;
    // A message whose input so far passes twice its output plus this, or a sixteenth of the connection's cap if that
    // is less, is refused. Deflate encoders never send that: incompressible data comes out of them about 0.03% larger
    // than it went in, anything else smaller. A stream of blocks that make no output had zlib walk the whole message,
    // up to the 16 MB cap, for nothing. Under the 64 KB cap a socket has before its session, a sixteenth (4 KB) is
    // what lets the rule work at all there.
    static constexpr size_t kInflateSlackBytes = 64u * 1024u;

    // The block that starts bitPos bits into a deflate stream: what reading its header costs the receive budget.
    // Its first three bits are BFINAL and BTYPE. A header past the end is the next message's first, charged with it;
    // one that starts in the last bits and ends in the next message pays what a dynamic block pays, its kind being
    // in bits not here yet (review gateway-4-3, n1).
    static size_t blockChargeAt(const unsigned char* bytes, size_t size, size_t bitPos)
    {
        if (bitPos >= size * 8)
            return 0;
        if (bitPos + 3 > size * 8)
            return kDynamicBlockChargeBytes;
        const unsigned type = (((unsigned)bytes[(bitPos + 1) >> 3] >> ((bitPos + 1) & 7)) & 1u) |
                              ((((unsigned)bytes[(bitPos + 2) >> 3] >> ((bitPos + 2) & 7)) & 1u) << 1);
        if (type == 0)
            return kStoredBlockChargeBytes;
        if (type == 1)
            return kFixedBlockChargeBytes;
        if (type == 2)
            return kDynamicBlockChargeBytes;
        return 0; // not a block type: zlib refuses it
    }

    // A compressed message pays the larger of the input inflating has taken and the output it has made, and its
    // blocks' charges on top: a block's tables cost the same whatever it makes, so the output it makes does not pay for
    // them (review gateway-4-3, M2). Its frames were charged as they were read, so only what goes past them is charged,
    // as it comes: a slice's worth at a time, and the rest when inflating ends (settleInflating). Then the rules: past
    // its cap and an eighth in all, or past twice its output plus the slack in input, the message is refused.
    int chargeInflating(size_t taken, size_t output, size_t blockCharges, size_t slack, size_t chargeCap)
    {
        const size_t due = std::max(taken, output) + blockCharges;
        inflateTaken = taken;
        inflateMade = output;
        if (due > messageWireBytes && due - messageWireBytes > messageExtraDue)
        {
            messageExtraDue = due - messageWireBytes;
            if (messageExtraDue - messageExtraCharged >= kInflateSliceBytes)
                settleInflating();
        }
        if (std::max(due, messageWireBytes) > chargeCap)
        {
            std::cerr << "inflating cost " << due << " bytes of charge for " << output << std::endl;
            return kInflateCostly;
        }
        if (taken > 2 * output + slack)
        {
            std::cerr << "inflating took " << taken << " bytes for " << output << std::endl;
            return kInflateLopsided;
        }
        return 0;
    }

    // Charges what inflating has cost past the message's bytes and is not charged yet.
    void settleInflating()
    {
        if (messageExtraDue > messageExtraCharged)
        {
            spendReceiveCredit(messageExtraDue - messageExtraCharged);
            messageExtraCharged = messageExtraDue;
        }
    }

    // produced: the bytes inflating made, kept or not. However it ends, what it cost is charged and the test record
    // says where it stopped.
    int inflateMessage(size_t plainStart, std::vector<char>& dest, size_t& produced)
    {
        inflateTaken = 0;
        inflateMade = 0;
        const int result = inflateSlices(plainStart, dest, produced);
        settleInflating();
        lastInflateInputBytes.store(inflateTaken, std::memory_order_relaxed);
        lastInflateOutputBytes.store(inflateMade, std::memory_order_relaxed);
        if (traffic)
        {
            traffic->inflateIn.fetch_add(inflateTaken, std::memory_order_relaxed);
            traffic->inflateOut.fetch_add(inflateMade, std::memory_order_relaxed);
        }
        return result;
    }

    int inflateSlices(size_t plainStart, std::vector<char>& dest, size_t& produced)
    {
        produced = 0;
        if (!deCompressor)
        {
            std::cerr << "decompressor not inited" << std::endl;
            return -1;
        }

        // RFC 7692 strips the 00 00 ff ff sync-flush tail. Put it back before inflate.
        std::vector<char> appendix = {0x00, 0x00, (char)0xff, (char)0xff};
        dest.insert(dest.end(), appendix.begin(), appendix.end());

        // The cap applies to the inflated bytes. A message under the cap on the wire could
        // inflate about a thousand times over (16 MB to 16 GB), and the size was only
        // checked once all of it had been inflated. One byte past the cap is enough to
        // know the message is too big.
        const size_t inflatedCap = (size_t)messageCap(assembleType) + 1;
        const size_t cap = maxMessageBytes.load();
        const size_t slack = std::min(kInflateSlackBytes, cap / 16);
        const size_t chargeCap = cap + cap / 8;

        // reasonable starting decompression buf size
        deCompressionBuf.resize(std::min(inflatedCap, (dest.size() - plainStart) * 3 + 1024));
        uint32_t decompressedSize = 0;
        // The message's bytes, then the tail, kInflateSliceBytes at a time.
        const size_t total = dest.size() - plainStart;
        const size_t messageBytes = total - appendix.size();
        const unsigned char* start = (const unsigned char*)dest.data() + plainStart;
        size_t blockCharges = blockChargeAt(start, total, 0);
        size_t fed = std::min(kInflateSliceBytes, total);
        deCompressor->next_in = (unsigned char*)start;
        deCompressor->avail_in = (uInt)fed;
        deCompressor->next_out = (unsigned char*)deCompressionBuf.data();
        deCompressor->avail_out = (uInt)deCompressionBuf.size();

        while (true)
        {
            uInt before = deCompressor->avail_out;
            int res = inflate(deCompressor.get(), Z_BLOCK);
            decompressedSize += before - deCompressor->avail_out;
            produced = decompressedSize;
            const size_t consumed = (size_t)(deCompressor->next_in - start);
            if (res != Z_OK && res != Z_BUF_ERROR && res != Z_STREAM_END)
            {
                // What the call took and made before it failed is charged too (review gateway-4-3, L1).
                chargeInflating(std::min(consumed, messageBytes), decompressedSize, blockCharges, slack, chargeCap);
                std::cerr << "Error while running zlib decompression: " << res << std::endl;
                return -1;
            }
            // At a block's end (and not the last block's) the next block is charged before zlib reads it. The bits
            // zlib holds unused (data_type's low six) are where it starts.
            const int at = deCompressor->data_type;
            if (res == Z_OK && (at & 128) && !(at & 64))
                blockCharges += blockChargeAt(start, total, consumed * 8 - (size_t)(at & 63));
            const int refused =
                chargeInflating(std::min(consumed, messageBytes), decompressedSize, blockCharges, slack, chargeCap);
            if (refused != 0)
                return refused;
            if (res == Z_STREAM_END)
            {
                if (deCompressor->avail_in != 0 || fed < total)
                {
                    std::cerr << "deflate data after the last block" << std::endl;
                    return -1;
                }
                break;
            }
            if (deCompressor->avail_out == 0)
            {
                if (deCompressionBuf.size() >= inflatedCap)
                {
                    std::cerr << "inflated message is over the message cap" << std::endl;
                    return kInflateTooBig;
                }
                uint32_t oldSize = (uint32_t)deCompressionBuf.size();
                // double decompression buffer size and try again, up to the cap
                deCompressionBuf.resize(std::min(inflatedCap, deCompressionBuf.size() * 2));
                deCompressor->next_out = (Bytef*)deCompressionBuf.data() + oldSize;
                deCompressor->avail_out = (uInt)(deCompressionBuf.size() - oldSize);
                continue;
            }
            if (deCompressor->avail_in == 0)
            {
                if (fed < total)
                {
                    const size_t next = std::min(kInflateSliceBytes, total - fed);
                    deCompressor->avail_in = (uInt)next;
                    fed += next;
                    continue;
                }
                // Every input byte is used and there is room left: the message ended at the sync flush. (After
                // the output filled exactly, this is the call that found nothing more.)
                break;
            }
            // Stopped at a block's end with input and room left.
            if (res == Z_OK)
                continue;
            std::cerr << "Error while running zlib decompression: no progress" << std::endl;
            return -1;
        }

        // on success copy the decompressed data to the output message
        dest.resize(plainStart + decompressedSize);
        memcpy(dest.data() + plainStart, deCompressionBuf.data(), decompressedSize);

        if (!deCompressorStream)
        {
            if (inflateReset(deCompressor.get()) != Z_OK)
            {
                std::cerr << "failed resetting decompressor" << std::endl;
                return -1;
            }
        }
        return 0;
    }

    int finishDataMessage(websocketMessage& m, bool useTLS)
    {
        // Kept or refused, the message was charged as it was read (pump, parseOne), and inflating it charged what
        // that cost beyond its bytes (inflateMessage): a refusal here has nothing left to charge. A message also costs
        // the same whatever its size, to finish and hand over (review gateway-4-3, M1).
        unchargedBytes += kMessageChargeBytes;
        size_t produced = 0;
        if (assembleCompressed)
        {
            const int inflated = inflateMessage(0, assembleBuf, produced);
            releaseIfLarge(deCompressionBuf);
            if (inflated != 0)
            {
                const bool tooBig =
                    inflated == kInflateTooBig || inflated == kInflateLopsided || inflated == kInflateCostly;
                return fail(tooBig ? kCloseTooBig : kCloseProtocol, useTLS);
            }
        }
        if (assembleType == FRAME_TEXT && !isValidUtf8(assembleBuf.data(), assembleBuf.size()))
            return fail(kCloseBadPayload, useTLS);
        if (assembleBuf.size() > messageCap(assembleType))
            return fail(kCloseTooBig, useTLS);

        m.type = assembleType;
        m.buf.swap(assembleBuf);
        assembleBuf.clear();
        releaseIfLarge(assembleBuf);
        assembling = false;
        assembleCompressed = false;
        messageSince = {};
        return (int)m.buf.size() > 0 ? (int)m.buf.size() : 1;
    }

    // One complete frame, or 0 if the buffer does not hold it yet.
    // Positive: an application data message is in m.
    // Negative: the connection is done.
    int parseOne(websocketMessage& m, bool useTLS)
    {
        while (true)
        {
            compactRead();
            if (!need(sizeof(websocketHeader)))
                return incomplete();

            uint32_t off = (uint32_t)readPos;
            websocketHeader h = {};
            derefRawData(getRawData<websocketHeader>(readBuf, off), h);
            bool fin = h.fin;
            bool rsv1 = h.rsv1;
            bool rsv2 = h.rsv2;
            bool rsv3 = h.rsv3;
            uint8_t opcode = h.opcode;
            bool masked = h.masked;
            uint64_t payloadLen = h.payloadLen;
            size_t header = sizeof(websocketHeader);

            if ((opcode >= 0x3 && opcode <= 0x7) || (opcode >= 0xB && opcode <= 0xF))
                return fail(kCloseProtocol, useTLS);
            if (rsv2 || rsv3)
                return fail(kCloseProtocol, useTLS);

            bool control = opcode >= 0x8;
            if (control && !fin)
                return fail(kCloseProtocol, useTLS);

            if (payloadLen == 126)
            {
                if (!need(sizeof(websocketHeader) + sizeof(uint16_t)))
                    return incomplete();
                uint16_t extended = 0;
                derefRawData(getRawData<uint16_t>(readBuf, off), extended);
                payloadLen = swapEndianness(extended);
                // 126 is only legal when the length does not fit in 7 bits.
                if (payloadLen < 126)
                    return fail(kCloseProtocol, useTLS);
                header = sizeof(websocketHeader) + sizeof(uint16_t);
            }
            else if (payloadLen == 127)
            {
                if (!need(sizeof(websocketHeader) + sizeof(uint64_t)))
                    return incomplete();
                uint64_t extended = 0;
                derefRawData(getRawData<uint64_t>(readBuf, off), extended);
                payloadLen = swapEndianness(extended);
                // The high bit of a 64-bit length must be 0 (RFC 6455 section 5.2).
                if (payloadLen & (1ull << 63))
                    return fail(kCloseProtocol, useTLS);
                if (payloadLen <= 65535)
                    return fail(kCloseProtocol, useTLS);
                header = sizeof(websocketHeader) + sizeof(uint64_t);
            }

            if (!masked)
                return fail(kCloseProtocol, useTLS);
            if (control && payloadLen > 125)
                return fail(kCloseProtocol, useTLS);
            if (payloadLen > maxMessageBytes)
                return fail(kCloseTooBig, useTLS);
            // An uncompressed data frame over its message type's cap fails before it is buffered whole.
            const bool continuation = opcode == FRAME_CONTINUATION;
            if (!control && !(continuation ? assembleCompressed : rsv1) &&
                payloadLen > messageCap(continuation ? assembleType : (frameType)opcode))
                return fail(kCloseTooBig, useTLS);
            // So does a continuation whose length takes its message past the cap. Checked only once the frame was
            // whole, a peer held the message so far and nearly a whole continuation, about twice the cap, for as long
            // as the arrival rule let it trickle in (hardening 4, 4-L1).
            if (continuation && assembling && assembleBuf.size() + payloadLen > assembleCap())
                return fail(kCloseTooBig, useTLS);

            size_t total = header + 4 + (size_t)payloadLen;
            if (total < header)
                return fail(kCloseTooBig, useTLS);
            if (!need(total))
                return incomplete();

            uint8_t mask[4];
            for (int i = 0; i < 4; ++i)
            {
                mask[i] = {};
                derefRawData(getRawData<uint8_t>(readBuf, off), mask[i]);
            }

            std::vector<char> decoded((size_t)payloadLen);
            if (payloadLen > 0)
            {
                const char* encoded = getRawData<char>(readBuf, off, (uint32_t)payloadLen);
                if (!encoded)
                    return fail(kCloseProtocol, useTLS);
                for (uint64_t i = 0; i < payloadLen; ++i)
                    decoded[(size_t)i] = (char)(encoded[i] ^ mask[i % 4]);
            }
            readPos = off;
            // Now, so a large frame's bytes do not wait in the buffer for the next read, which may never come.
            compactRead();
            // Its bytes were charged as they were read; parsing it costs a little more, whatever its size.
            unchargedBytes += kFrameChargeBytes;

            lastActivity = std::chrono::steady_clock::now();

            if (opcode == FRAME_CLOSE)
                return handleClosePayloadWas(decoded, useTLS);
            if (opcode == FRAME_PING)
            {
                // Answering it costs more than parsing it, whether its Pong goes now or waits for earlier bytes.
                unchargedBytes += kPingChargeBytes;
                // Nothing goes after this side's Close frame.
                if (closeFrameSent)
                    continue;
                if (hasPendingSend())
                {
                    pongPayload.swap(decoded);
                    pongWaiting = true;
                    continue;
                }
                websocketMessage pong;
                pong.type = FRAME_PONG;
                pong.wantCompression = false;
                pong.buf.swap(decoded);
                int rc = sendWebsocketMessage(pong, useTLS);
                if (rc < 0 && rc != socket::kWouldBlock)
                    return rc;
                continue;
            }
            if (opcode == FRAME_PONG)
            {
                awaitingPong = false;
                continue;
            }
            // This side asked to close: data the peer still sends is dropped while its Close reply is awaited.
            if (localClose)
                continue;

            bool first = !assembling;
            if (rsv1 && (!enableDeflate || !first || control))
                return fail(kCloseProtocol, useTLS);
            if (!enableDeflate && rsv1)
                return fail(kCloseProtocol, useTLS);

            if (!assembling)
            {
                if (opcode != FRAME_TEXT && opcode != FRAME_BINARY)
                    return fail(kCloseProtocol, useTLS);
                assembling = true;
                assembleType = (frameType)opcode;
                assembleCompressed = rsv1;
                assembleBuf.clear();
                messageWireBytes = 0;
                messageExtraDue = 0;
                messageExtraCharged = 0;
            }
            else
            {
                if (opcode != FRAME_CONTINUATION)
                    return fail(kCloseProtocol, useTLS);
                if (rsv1)
                    return fail(kCloseProtocol, useTLS);
            }

            if (assembleBuf.size() + decoded.size() > assembleCap())
                return fail(kCloseTooBig, useTLS);
            assembleBuf.insert(assembleBuf.end(), decoded.begin(), decoded.end());
            messageWireBytes += total;

            if (fin)
                return finishDataMessage(m, useTLS);
        }
    }

    int handleClosePayloadWas(std::vector<char>& decoded, bool useTLS)
    {
        size_t len = decoded.size();
        if (len == 1)
            return fail(kCloseProtocol, useTLS);
        if (len >= 2)
        {
            uint32_t codeOff = 0;
            uint16_t codeBE = 0;
            derefRawData(getRawData<uint16_t>(decoded, codeOff), codeBE);
            uint16_t code = swapEndianness(codeBE);
            if (code < kCloseNormal || code == kCloseReserved || code == kCloseNoStatus ||
                code == kCloseAbnormal || code == kCloseTlsFailure ||
                (code >= kCloseLibraryStart && code < kClosePrivateStart))
                return fail(kCloseProtocol, useTLS);
            if (len > 2 && !isValidUtf8(decoded.data() + 2, len - 2))
                return fail(kCloseBadPayload, useTLS);
        }
        sawPeerClose = true;
        sendCloseFrame(kCloseNormal, useTLS);
        return localClose ? kCloseQuiet : -3;
    }

    bool compressPayload(const char* in, size_t inLen, const char*& out, size_t& outLen)
    {
        compressionBuf.resize(compressBound(inLen));
        compressor->next_out = (unsigned char*)compressionBuf.data();
        compressor->avail_out = (uInt)compressionBuf.size();
        std::vector<unsigned char> raw(reinterpret_cast<const unsigned char *>(in),
            reinterpret_cast<const unsigned char *>(in) + inLen);
        compressor->next_in = raw.data();
        compressor->avail_in = (uInt)inLen;

        int flushMode = Z_SYNC_FLUSH;
        int res = deflate(compressor.get(), flushMode);
        if (res < 0)
        {
            std::cerr << "websocket message compression res: " << res << std::endl;
            return false;
        }
        if (compressor->avail_in > 0 || compressor->avail_out == 0)
        {
            std::cerr << "couldn't deflate all input in one go" << std::endl;
            return false;
        }

        size_t produced = compressionBuf.size() - compressor->avail_out;
        bool hasTail = produced >= 4 &&
            (unsigned char)compressionBuf[produced - 4] == 0x00 &&
            (unsigned char)compressionBuf[produced - 3] == 0x00 &&
            (unsigned char)compressionBuf[produced - 2] == 0xFF &&
            (unsigned char)compressionBuf[produced - 1] == 0xFF;
        if (hasTail)
            produced -= 4;

        if (!compressorStream)
        {
            if (deflateReset(compressor.get()) != Z_OK)
            {
                std::cerr << "failed resetting compressor state" << std::endl;
                return false;
            }
        }

        out = compressionBuf.data();
        outLen = produced;
        if (traffic)
        {
            traffic->deflateIn.fetch_add(inLen, std::memory_order_relaxed);
            traffic->deflateOut.fetch_add(produced, std::memory_order_relaxed);
        }
        return true;
    }

    // Sends a handshake reply on the non-blocking handshake socket, waiting out a full
    // send buffer until deadline.
    bool sendHttp(const std::string& msg, bool useTLS, std::chrono::steady_clock::time_point deadline)
    {
        size_t sent = 0;
        while (sent < msg.size())
        {
            int n = sendSome(msg.data() + sent, (int)(msg.size() - sent), useTLS);
            if (n == socket::kWouldBlock)
            {
                if (std::chrono::steady_clock::now() >= deadline)
                    return false;
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            if (n <= 0)
                return false;
            sent += (size_t)n;
        }
        return true;
    }

    void sendHttp400(bool useTLS)
    {
        const char* msg =
            "HTTP/1.1 400 Bad Request\r\n"
            "Connection: close\r\n"
            "Content-Length: 0\r\n"
            "\r\n";
        sendSome(msg, (int)strlen(msg), useTLS);
    }

    bool readHandshake(bool useTLS, std::chrono::steady_clock::time_point deadline)
    {
        // Each read is searched from where the last search stopped, less the three bytes a split "\r\n\r\n" can leave
        // behind it. Copying and searching the whole request after every read took a request sent a byte at a time
        // (up to kMaxHandshakeBytes reads) about 130 MB of copying (review gateway-4-3, L4). A request that has not
        // ended after kMaxHandshakeReads reads, or with TLS kMaxHandshakeRecords records, is refused like one past
        // kMaxHandshakeBytes.
        static const char kEnd[] = "\r\n\r\n";
        size_t searched = 0;
        uint32_t reads = 0;
        const uint64_t recordsBefore = useTLS ? tlsSession.readCounts().records : 0;
        while (true)
        {
            const size_t from = searched > 3 ? searched - 3 : 0;
            if (std::search(readBuf.begin() + (std::ptrdiff_t)from, readBuf.end(), kEnd, kEnd + 4) != readBuf.end())
                return true;
            searched = readBuf.size();

            auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
                return false;
            int waitMs = (int)std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count() + 1;
            int ready = s.waitReadable(waitMs);
            if (ready <= 0)
                return false;
            if (readBuf.size() >= kMaxHandshakeBytes || reads == kMaxHandshakeReads ||
                (useTLS && tlsSession.readCounts().records - recordsBefore >= kMaxHandshakeRecords))
                return false;
            reads += 1;
            int n = pullBytes(useTLS);
            if (n < 0)
                return false;
        }
    }

    std::string headerValue(const std::vector<std::string>& lines, const char* key)
    {
        std::string want = asciiLower(key);
        for (size_t i = 0; i < lines.size(); ++i)
        {
            std::string line = lines[i];
            std::string lower = asciiLower(line);
            if (lower.compare(0, want.size(), want) == 0)
                return trimWs(line.substr(want.size()));
        }
        return "";
    }

    bool acceptSubprotocol(const std::string& offered, std::string& chosen)
    {
        if (subprotocols.empty())
            return true;
        if (offered.empty())
        {
            chosen.clear();
            return true;
        }
        size_t pos = 0;
        while (pos < offered.size())
        {
            size_t comma = offered.find(',', pos);
            if (comma == std::string::npos)
                comma = offered.size();
            std::string token = trimWs(offered.substr(pos, comma - pos));
            for (size_t i = 0; i < subprotocols.size(); ++i)
            {
                if (token == subprotocols[i])
                {
                    chosen = token;
                    return true;
                }
            }
            pos = comma + 1;
        }
        return false;
    }

    // The decompressor. The compressor is made by makeCompressor() for the first message that is compressed:
    // at MAX_MEM_LEVEL it takes about 400 KB, which every connection paid from its handshake, also one that
    // never sends a message large enough to compress.
    bool initDeflate()
    {
        if (std::string(zlibVersion()) != std::string(ZLIB_VERSION))
        {
            std::cerr << "Zlib version mismatch" << std::endl;
            return false;
        }
        // zlib's raw deflate has no 256-byte window (deflateInit2 refuses 8). Refused here as it was when the
        // handshake made the compressor.
        if (compressorBits == 8)
            return false;

        z_stream* decomp = (z_stream*)malloc(sizeof(z_stream));
        if (!decomp)
            return false;
        memset(decomp, 0, sizeof(z_stream));

        int res = inflateInit2(decomp, -deCompressorBits);
        if (res != Z_OK)
        {
            std::cerr << "error while initing zlib decompressor: " << res << std::endl;
            free(decomp);
            return false;
        }
        deCompressor.reset(decomp);
        return true;
    }

    // False when it cannot be made: the message then goes uncompressed, which permessage-deflate allows.
    bool makeCompressor()
    {
        if (compressor)
            return true;
        z_stream* comp = (z_stream*)malloc(sizeof(z_stream));
        if (!comp)
            return false;
        memset(comp, 0, sizeof(z_stream));

        int res = deflateInit2(comp, compressionLevel, Z_DEFLATED, -compressorBits, MAX_MEM_LEVEL, Z_DEFAULT_STRATEGY);
        if (res != Z_OK)
        {
            std::cerr << "error while initing zlib compressor: " << res << std::endl;
            free(comp);
            return false;
        }
        compressor.reset(comp);
        return true;
    }

public:
    // What reading costs the receive budget beyond the bytes read. Each byte read is charged as it is read, frame
    // headers included, wherever its message ends, and each read at least kReadChargeBytes, with TLS each record it
    // began too, and each KeyUpdate it took kKeyUpdateChargeBytes more (readCharge); each frame parsed costs
    // kFrameChargeBytes more, each data message kMessageChargeBytes more again, and each Ping kPingChargeBytes for its
    // answer. A compressed message pays its inflating too: the larger of its input and its output, plus a charge for
    // each deflate block by kind, less the bytes already charged. Sized from what each costs the receive thread
    // against an upload of incompressible data (results/hardening-4/gateway, rounds 6c and 6d), so that no shape of
    // reads, records, frames or blocks costs more than three times as much per byte charged.
    static constexpr size_t kReadChargeBytes = 1024;
    static constexpr size_t kKeyUpdateChargeBytes = 8192;
    static constexpr size_t kMessageChargeBytes = 512;
    static constexpr size_t kFrameChargeBytes = 32;
    // Browsers never send a Ping (the WebSocket API has no way to). A Pong written at once is a TLS record and a
    // write on the receive thread, so the answer is charged for that every time, though most wait and go together.
    static constexpr size_t kPingChargeBytes = 512;
    static constexpr size_t kStoredBlockChargeBytes = 16;
    static constexpr size_t kFixedBlockChargeBytes = 32;
    static constexpr size_t kDynamicBlockChargeBytes = 1024;

    // The last message inflated in this process: the input inflating took (the tail not counted) and the output it
    // made, kept or refused. For tests.
    static inline std::atomic<uint64_t> lastInflateInputBytes{0};
    static inline std::atomic<uint64_t> lastInflateOutputBytes{0};

    websocketConnection(class socket&& ss)
    {
        s = std::move(ss);
    }

    websocketConnection(const websocketConnection&) = delete;
    websocketConnection& operator=(const websocketConnection&) = delete;

    websocketConnection(websocketConnection&& other) noexcept
        : s(std::move(other.s))
        , tlsSession(std::move(other.tlsSession))
        , useTlsFlag(other.useTlsFlag)
        , traffic(other.traffic)
        , readBuf(std::move(other.readBuf))
        , readPos(other.readPos)
        , pendingOut(std::move(other.pendingOut))
        , pendingOutHead(other.pendingOutHead)
        , assembling(other.assembling)
        , assembleType(other.assembleType)
        , assembleCompressed(other.assembleCompressed)
        , assembleBuf(std::move(other.assembleBuf))
        , messageWireBytes(other.messageWireBytes)
        , messageExtraDue(other.messageExtraDue)
        , messageExtraCharged(other.messageExtraCharged)
        , inflateTaken(other.inflateTaken)
        , inflateMade(other.inflateMade)
        , unchargedBytes(other.unchargedBytes)
        , tlsReadSeen(other.tlsReadSeen)
        , enableDeflate(other.enableDeflate)
        , compressorStream(other.compressorStream)
        , deCompressorStream(other.deCompressorStream)
        , compressorBits(other.compressorBits)
        , deCompressorBits(other.deCompressorBits)
        , compressor(std::move(other.compressor))
        , deCompressor(std::move(other.deCompressor))
        , compressionBuf(std::move(other.compressionBuf))
        , deCompressionBuf(std::move(other.deCompressionBuf))
        , url(std::move(other.url))
        , host(std::move(other.host))
        , origin(std::move(other.origin))
        , subprotocols(std::move(other.subprotocols))
        , allowedOrigins(std::move(other.allowedOrigins))
        , maxFramePayload(other.maxFramePayload)
        , maxMessageBytes(other.maxMessageBytes.load())
        , maxTextBytes(other.maxTextBytes.load())
        , maxBinaryBytes(other.maxBinaryBytes.load())
        , closeFrameSent(other.closeFrameSent)
        , localClose(other.localClose)
        , sawPeerClose(other.sawPeerClose)
        , readEnded(other.readEnded)
        , closeDeadline(other.closeDeadline)
        , lastActivity(other.lastActivity)
        , pingSent(other.pingSent)
        , awaitingPong(other.awaitingPong)
        , pongWaiting(other.pongWaiting)
        , pongPayload(std::move(other.pongPayload))
        , readPaused(other.readPaused)
        , parkTicket(other.parkTicket)
        , lineTurn(other.lineTurn)
        , draining(other.draining)
        , sendsQueued(other.sendsQueued)
        , budgetFromOwner(other.budgetFromOwner)
        , drainUnsentSeen(other.drainUnsentSeen)
        , messageSince(other.messageSince)
        , arrivalGraceMs(other.arrivalGraceMs)
        , minArrivalBytesPerSec(other.minArrivalBytesPerSec)
        , receiveBudget(std::move(other.receiveBudget))
    {
        other.readPos = 0;
        other.pendingOutHead = 0;
        other.enableDeflate = false;
        other.assembling = false;
        other.closeFrameSent = false;
        other.localClose = false;
    }

    websocketConnection& operator=(websocketConnection&& other) noexcept
    {
        if (this != &other)
        {
            close(useTlsFlag, false);
            s = std::move(other.s);
            tlsSession = std::move(other.tlsSession);
            useTlsFlag = other.useTlsFlag;
            traffic = other.traffic;
            readBuf = std::move(other.readBuf);
            readPos = other.readPos;
            pendingOut = std::move(other.pendingOut);
            pendingOutHead = other.pendingOutHead;
            assembling = other.assembling;
            assembleType = other.assembleType;
            assembleCompressed = other.assembleCompressed;
            assembleBuf = std::move(other.assembleBuf);
            messageWireBytes = other.messageWireBytes;
            messageExtraDue = other.messageExtraDue;
            messageExtraCharged = other.messageExtraCharged;
            inflateTaken = other.inflateTaken;
            inflateMade = other.inflateMade;
            unchargedBytes = other.unchargedBytes;
            tlsReadSeen = other.tlsReadSeen;
            enableDeflate = other.enableDeflate;
            compressorStream = other.compressorStream;
            deCompressorStream = other.deCompressorStream;
            compressorBits = other.compressorBits;
            deCompressorBits = other.deCompressorBits;
            compressor = std::move(other.compressor);
            deCompressor = std::move(other.deCompressor);
            compressionBuf = std::move(other.compressionBuf);
            deCompressionBuf = std::move(other.deCompressionBuf);
            url = std::move(other.url);
            host = std::move(other.host);
            origin = std::move(other.origin);
            subprotocols = std::move(other.subprotocols);
            allowedOrigins = std::move(other.allowedOrigins);
            maxFramePayload = other.maxFramePayload;
            maxMessageBytes.store(other.maxMessageBytes.load());
            maxTextBytes.store(other.maxTextBytes.load());
            maxBinaryBytes.store(other.maxBinaryBytes.load());
            closeFrameSent = other.closeFrameSent;
            localClose = other.localClose;
            sawPeerClose = other.sawPeerClose;
            readEnded = other.readEnded;
            closeDeadline = other.closeDeadline;
            lastActivity = other.lastActivity;
            pingSent = other.pingSent;
            awaitingPong = other.awaitingPong;
            pongWaiting = other.pongWaiting;
            pongPayload = std::move(other.pongPayload);
            readPaused = other.readPaused;
            parkTicket = other.parkTicket;
            lineTurn = other.lineTurn;
            draining = other.draining;
            sendsQueued = other.sendsQueued;
            budgetFromOwner = other.budgetFromOwner;
            drainUnsentSeen = other.drainUnsentSeen;
            messageSince = other.messageSince;
            arrivalGraceMs = other.arrivalGraceMs;
            minArrivalBytesPerSec = other.minArrivalBytesPerSec;
            receiveBudget = std::move(other.receiveBudget);
            other.readPos = 0;
            other.pendingOutHead = 0;
            other.enableDeflate = false;
            other.closeFrameSent = false;
            other.localClose = false;
        }
        return *this;
    }

    void setLimits(uint32_t framePayload, uint32_t messageBytes)
    {
        if (framePayload > 0)
            maxFramePayload = framePayload;
        if (messageBytes > 0)
            maxMessageBytes.store(messageBytes);
    }

    // See maxTextBytes.
    void setTypeLimits(uint32_t textBytes, uint32_t binaryBytes)
    {
        maxTextBytes.store(textBytes);
        maxBinaryBytes.store(binaryBytes);
    }

    void setSubprotocols(std::vector<std::string> protocols)
    {
        subprotocols = std::move(protocols);
    }

    // An empty list accepts any Origin; otherwise the upgrade needs an Origin equal to one entry.
    void setAllowedOrigins(std::vector<std::string> origins)
    {
        allowedOrigins = std::move(origins);
    }

    // Where this connection counts its bytes (websocketServer::traffic()); null counts nothing.
    void setTraffic(websocketTraffic* counters)
    {
        traffic = counters;
    }

    // Upgrades refused for their Origin, in this process.
    static inline std::atomic<uint64_t> originsRefused{0};

    // Parses one message from the buffer. Only when the buffer does not hold a whole one and readSocket is
    // set, reads the socket once and parses again: reading first grew the buffer by a chunk for every
    // message a fast peer sent.
    // >0 application message, 0 need more, <0 connection finished.
    int pump(websocketMessage& m, bool useTLS, bool readSocket)
    {
        const int result = pumpOnce(m, useTLS, readSocket);
        if (unchargedBytes != 0)
        {
            spendReceiveCredit(unchargedBytes);
            unchargedBytes = 0;
        }
        return result;
    }

    int pumpOnce(websocketMessage& m, bool useTLS, bool readSocket)
    {
        if (!s.isValid())
            return localClose ? kCloseQuiet : socket::kPeerClosed;
        if (sawPeerClose)
            return localClose ? kCloseQuiet : -3;

        int parsed = parseOne(m, useTLS);
        // A socket at end of stream stays readable, so every pass below has to end the
        // connection once nothing more can come, or the receive loop spins on it.
        if (parsed == 0 && readSocket)
        {
            // parseOne refuses a frame over the cap from its header, so an unparsed rest never passes this.
            // Kept as the buffer's own bound: past it, the connection ends.
            if (buffered() > maxMessageBytes + 14)
            {
                readEnded = true;
                return fail(kCloseTooBig, useTLS);
            }
            int n = pullBytes(useTLS);
            // Charged as read, whatever becomes of them: a message refused part-way, closed for arriving too slowly,
            // dropped by the peer or never finished cost its reading as much as one taken; and so is a read that
            // returned nothing, part of a record or a record with nothing in it (readCharge). (The handshake's own
            // reads are not: its request is no frame, and a large one would have used up a small budget before
            // the first frame, such as a data socket's allowance before its session.)
            unchargedBytes += readCharge(n, useTLS);
            // A close this side started is one the app already knows about.
            if (n < 0 && buffered() < 2)
                return localClose ? kCloseQuiet : n;
            parsed = parseOne(m, useTLS);
        }
        // A frame still incomplete when the read side ended never will be: the peer is gone.
        if (parsed == 0 && readEnded)
            return localClose ? kCloseQuiet : -3;
        // Nothing more is read after a frame failed the connection (RFC 6455 section 7.1.7). The failed frame
        // stays in the buffer, and parsing it again on every later turn failed again while the close waited for
        // a reply: with the socket readable at end of stream, that spun the receive thread until the timeout.
        if (parsed < 0)
            readEnded = true;
        return parsed;
    }

    int sendWebsocketMessage(const websocketMessage& m, bool useTLS)
    {
        if (!s.isValid())
            return socket::kPeerClosed;

        const char* buf = m.buf.data();
        size_t bufSize = m.buf.size();
        bool compressed = false;
        bool control = m.type == FRAME_CLOSE || m.type == FRAME_PING || m.type == FRAME_PONG;

        if (!control && enableDeflate && buf && bufSize >= minBufferSizeForCompression && m.wantCompression &&
            makeCompressor())
        {
            if (!compressPayload(buf, bufSize, buf, bufSize))
                return fail(kCloseProtocol, useTLS);
            compressed = true;
        }

        if (control && bufSize > 125)
            return fail(kCloseProtocol, useTLS);
        // Pings and Pongs count too; only the Close frame that fail() sends may pass the cap.
        if (m.type != FRAME_CLOSE && pendingOut.size() - pendingOutHead + bufSize > kMaxPendingSendBytes)
        {
            std::cerr << "Websocket peer is not reading: over " << kMaxPendingSendBytes << " bytes unsent" << std::endl;
            return fail(kClosePolicy, useTLS);
        }

        size_t offset = 0;
        bool first = true;
        if (bufSize == 0)
        {
            writeFrame(pendingOut, true, false, (uint8_t)m.type, nullptr, 0);
            return flushPendingSend(useTLS);
        }

        while (offset < bufSize)
        {
            size_t chunk = bufSize - offset;
            bool fin = true;
            if (!control && chunk > maxFramePayload)
            {
                chunk = maxFramePayload;
                fin = false;
            }
            uint8_t opcode = first ? (uint8_t)m.type : (uint8_t)FRAME_CONTINUATION;
            bool rsv1 = compressed && first;
            writeFrame(pendingOut, fin, rsv1, opcode, buf + offset, chunk);
            offset += chunk;
            first = false;
            if (control)
                break;
        }
        // The frames hold a copy now.
        releaseIfLarge(compressionBuf);
        return flushPendingSend(useTLS);
    }

    int flushSend(bool useTLS)
    {
        return flushPendingSend(useTLS);
    }

    bool hasPendingSend() const
    {
        return pendingOutHead < pendingOut.size();
    }

    bool hasBufferedInput() const
    {
        return buffered() > 0;
    }

    int serviceKeepalive(bool useTLS, std::chrono::steady_clock::time_point now, int intervalMs)
    {
        // A paused connection's Pong is not read until it resumes: the peer showed it was alive by filling the
        // queue, and resumeReading() counts as activity.
        if (intervalMs <= 0 || !s.isValid() || localClose || closeFrameSent || readPaused)
            return 0;
        if (awaitingPong)
        {
            if (now - pingSent >= std::chrono::milliseconds(intervalMs))
                return fail(kCloseGoingAway, useTLS);
            return 0;
        }
        if (now - lastActivity >= std::chrono::milliseconds(intervalMs))
        {
            websocketMessage ping;
            ping.type = FRAME_PING;
            ping.wantCompression = false;
            awaitingPong = true;
            pingSent = now;
            int rc = sendWebsocketMessage(ping, useTLS);
            if (rc < 0 && rc != socket::kWouldBlock)
                return rc;
            return rc;
        }
        return 0;
    }

    // Fails the connection when its unfinished message arrives slower than the minimum (setArrival). Nothing more
    // is read then, so the partial message's buffers go at once.
    int serviceArrival(bool useTLS, std::chrono::steady_clock::time_point now)
    {
        if (minArrivalBytesPerSec == 0 || readPaused || localClose || closeFrameSent || !s.isValid() ||
            messageSince == std::chrono::steady_clock::time_point{})
            return 0;
        const int64_t lateMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(now - messageSince).count() - arrivalGraceMs;
        if (lateMs <= 0)
            return 0;
        const uint64_t due = (uint64_t)lateMs * minArrivalBytesPerSec / 1000;
        if (assembleBuf.size() + buffered() >= due)
            return 0;
        std::cerr << "Websocket message arrives under " << minArrivalBytesPerSec << " bytes a second" << std::endl;
        std::vector<char>().swap(readBuf);
        readPos = 0;
        std::vector<char>().swap(assembleBuf);
        assembling = false;
        messageSince = {};
        readEnded = true;
        return fail(kClosePolicy, useTLS);
    }

    // Startup setting (websocketServer::setMessageArrival); a rate of 0 turns the check off (the default).
    void setArrival(int graceMs, uint32_t bytesPerSec)
    {
        arrivalGraceMs = graceMs;
        minArrivalBytesPerSec = bytesPerSec;
    }

    // A budget of this connection's own (websocketReceiveBudget); a burst of 0 means none.
    void setReceiveBudget(uint64_t burst, uint64_t perSecond)
    {
        budgetFromOwner = false;
        if (burst == 0)
            receiveBudget.reset();
        else
            receiveBudget = std::make_shared<websocketReceiveBudget>(burst, perSecond);
    }

    // A budget other connections may draw on too, from the owner; null means none.
    void setSharedReceiveBudget(std::shared_ptr<websocketReceiveBudget> budget)
    {
        budgetFromOwner = budget != nullptr;
        receiveBudget = std::move(budget);
    }

    // Whether the receive budget came from the owner (setSharedReceiveBudget).
    bool hasOwnerBudget() const
    {
        return budgetFromOwner;
    }

    // Takes a message's bytes from the receive budget. True when that used it up: the server then pauses the
    // connection until receiveCreditLeft().
    bool spendReceiveCredit(size_t bytes)
    {
        return receiveBudget && receiveBudget->spend(bytes);
    }

    // True when the receive budget is used up now that the message pump just handed over is paid for: its bytes were
    // charged as they were read and its inflating as it went, so nothing is left to charge here. The server then
    // pauses the connection until receiveCreditLeft().
    bool spendMessageCredit(const websocketMessage&)
    {
        return receiveBudget && !receiveBudget->left(std::chrono::steady_clock::now());
    }

    bool receiveCreditLeft(std::chrono::steady_clock::time_point now)
    {
        return !receiveBudget || receiveBudget->left(now);
    }

    bool isMessageUnfinished() const
    {
        return messageSince != std::chrono::steady_clock::time_point{};
    }

    // Bytes the connection's buffers hold allocated, used or not.
    size_t heldBufferBytes() const
    {
        return readBuf.capacity() + pendingOut.capacity() + assembleBuf.capacity() + compressionBuf.capacity() +
               deCompressionBuf.capacity();
    }

    // A draining connection waits for nothing from its peer, so its deadline holds whatever the peer sent.
    bool closeTimedOut(std::chrono::steady_clock::time_point now) const
    {
        return localClose && (draining || !sawPeerClose) && now >= closeDeadline;
    }

    // Sends a normal close and keeps the socket until the peer replies or the timeout.
    // Returns kCloseQuiet when the caller should drop the socket immediately.
    int beginLocalClose(bool useTLS, bool clean)
    {
        // A peer whose read side ended cannot answer a Close, so the socket goes now instead of
        // at the deadline. One that only half-closed can still read: the Close frame and what is
        // queued get one try first, without waiting.
        if (localClose)
            return (sawPeerClose || readEnded) ? kCloseQuiet : 0;
        localClose = true;
        closeDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kCloseHandshakeTimeoutMs);
        if (clean && readEnded)
            sendCloseFrame(kCloseNormal, useTLS);
        if (!clean || readEnded)
        {
            closeFrameSent = true;
            return kCloseQuiet;
        }
        int rc = sendCloseFrame(kCloseNormal, useTLS);
        if (rc < 0 && rc != socket::kWouldBlock)
            return kCloseQuiet;
        return 0;
    }

    std::string getURL() const { return url; }
    std::string getHost() const { return host; }
    std::string getOrigin() const { return origin; }

    bool isOpen()
    {
        return s.isValid();
    }

    void addToWaitSet(EventWait& waitSet, uint32_t id)
    {
        waitSet.add(s, id);
    }

    void noteWriteInterest(EventWait& waitSet, uint32_t id, bool wantWrite)
    {
        waitSet.modify(id, !readPaused, wantWrite);
    }

    // Stops and restarts read interest while the app is behind on this connection's messages.
    void pauseReading(EventWait& waitSet, uint32_t id)
    {
        readPaused = true;
        waitSet.modify(id, false, hasPendingSend());
    }

    void resumeReading(EventWait& waitSet, uint32_t id)
    {
        readPaused = false;
        lastActivity = std::chrono::steady_clock::now();
        awaitingPong = false;
        // The peer could not send while the connection was paused: an unfinished message's time starts again.
        if (messageSince != std::chrono::steady_clock::time_point{})
            messageSince = lastActivity;
        waitSet.modify(id, true, hasPendingSend());
    }

    bool isReadPaused() const
    {
        return readPaused;
    }

    // The budget this connection's messages draw on, null when none: the server keeps a line of paused connections
    // per budget.
    const std::shared_ptr<websocketReceiveBudget>& sharedReceiveBudget() const
    {
        return receiveBudget;
    }

    // This paused connection's place in its budget's line, 0 when it is in none (websocketServer::parkLocked).
    uint64_t parkedTicket() const
    {
        return parkTicket;
    }

    void setParkedTicket(uint64_t ticket)
    {
        parkTicket = ticket;
    }

    // Its line gave it a turn it has not taken yet (websocketServer::giveLineTurnLocked). Under connectionsMutex.
    bool holdsLineTurn() const
    {
        return lineTurn;
    }

    void setLineTurn(bool held)
    {
        lineTurn = held;
    }

    // Reads and drops what the socket holds now, up to kCloseDiscardBytes, waiting for nothing: a connection's socket
    // is non-blocking from the time it joins the server's wait set, and one that is not is left as it is.
    void discardUnreadInput()
    {
        if (!s.isValid() || !s.isNonBlocking())
            return;
        char sink[4096];
        size_t dropped = 0;
        while (dropped < kCloseDiscardBytes)
        {
            const int got = s.receive(sink, (int)sizeof(sink), true);
            if (got <= 0)
                return;
            dropped += (size_t)got;
        }
    }

    // Whether a read of this connection would find something now, the end of its stream or an error included: bytes
    // in the socket (a poll that does not wait), or with TLS bytes or plaintext that OpenSSL holds. Takes nothing.
    bool inputWaiting(bool useTLS)
    {
        return (useTLS && tlsSession.hasPendingInput()) || (s.isValid() && s.receivedAnyBytes());
    }

    // websocketServer::closeConnection(c, false): the connection ends without waiting for the peer. It is read no
    // more (a hang-up alone is reported, and ends it at once), it leaves its receive budget, so it is in no line and
    // charges nothing, and the app gets nothing more from it. What the app queued for it before the close still goes
    // out (noteSendsQueued, drained()); then close(useTLS, true) ends the stream with a Close frame, the TLS
    // close_notify and a FIN. closeDeadline bounds the wait for a peer that does not read.
    //
    // Nothing is read from it again, so what it held for reading goes at once: the read buffer, the message being
    // assembled and the inflater (review gateway-5b, M1).
    void beginDrain(EventWait& waitSet, uint32_t id)
    {
        draining = true;
        if (!localClose)
        {
            localClose = true;
            closeDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kCloseHandshakeTimeoutMs);
        }
        readPaused = true;
        receiveBudget.reset();
        budgetFromOwner = false;
        std::vector<char>().swap(readBuf);
        readPos = 0;
        std::vector<char>().swap(assembleBuf);
        assembling = false;
        std::vector<char>().swap(deCompressionBuf);
        deCompressor.reset();
        drainUnsentSeen = SIZE_MAX;
        if (s.isValid())
            waitSet.modify(id, false, hasPendingSend());
    }

    // Bytes queued for the peer that the socket has not taken.
    size_t unsentBytes() const
    {
        return pendingOut.size() - pendingOutHead;
    }

    // A draining connection holds more unsent than kMaxDrainUnsentBytes: it ends at once.
    bool drainOverfull() const
    {
        return draining && unsentBytes() > kMaxDrainUnsentBytes;
    }

    // Once a timer pass, for a draining connection: true when it holds unsent bytes and has sent none since the pass
    // before (its peer does not read, or reads too little to open its window), or holds too many; it then ends at
    // once. Under connectionsMutex, while no turn or send holds the connection.
    bool drainStalled()
    {
        const size_t unsent = unsentBytes();
        if (unsent == 0)
        {
            drainUnsentSeen = SIZE_MAX;
            return false;
        }
        const bool stalled = unsent >= drainUnsentSeen;
        drainUnsentSeen = unsent;
        return stalled || unsent > kMaxDrainUnsentBytes;
    }

    bool isDraining() const
    {
        return draining;
    }

    // The send thread reached the close: the frames the app queued before it are written or wait in pendingOut.
    void noteSendsQueued()
    {
        sendsQueued = true;
    }

    // The send thread is past the close closeConnection(c, false) queued: what the app queues from now on is not
    // sent, also while the drain waits for a turn or a send to end (review gateway-5b, n1). Under connectionsMutex.
    bool sendsEnded() const
    {
        return sendsQueued;
    }

    // Draining, and nothing the app queued before the close is left to send: the connection can end.
    bool drained() const
    {
        return draining && sendsQueued && !hasPendingSend();
    }

    // This side began a close and waits for the peer's Close or its deadline.
    bool isClosing() const
    {
        return localClose;
    }

    // The wait reported this paused connection, which has no read interest: so a hang-up or an error, and those stay
    // raised. The peer is gone, and the read side ends here without reading what it left queued. kCloseQuiet when
    // this side is already closing the connection (the app asked for it and knows), so that close finishes at once:
    // returning a peer's close there pushed a close to the app and logged a line on every pass, and the close could
    // not finish with the read side still open, until the close timeout. Otherwise -3, a close by the other side.
    int endPausedRead()
    {
        readEnded = true;
        return localClose ? kCloseQuiet : -3;
    }

    // firstByteBy, when set, is when the peer's first byte must have come (websocketServer::setHandshakeFirstByteMs).
    // A socket that waited for a handshake thread past it and sent nothing ends without waiting. timeoutMs bounds
    // the whole handshake; 0 or less means kHandshakeTimeoutMs.
    bool handshake(bool useTLS, bool allowDeflate = true, std::chrono::steady_clock::time_point firstByteBy = {},
                   int timeoutMs = kHandshakeTimeoutMs)
    {
        useTlsFlag = useTLS;
        // One deadline covers TLS, the HTTP request, and the reply, on a non-blocking socket.
        // Blocking reads let a peer that sent nothing, or one byte at a time, hold one of the
        // server's few handshake threads for as long as it liked.
        const auto start = std::chrono::steady_clock::now();
        const auto deadline = start + std::chrono::milliseconds(timeoutMs > 0 ? timeoutMs : kHandshakeTimeoutMs);
        if (!s.setNonBlocking(true))
            return false;
        if (firstByteBy != std::chrono::steady_clock::time_point{})
        {
            const int waitMs = firstByteBy > start
                ? (int)std::chrono::duration_cast<std::chrono::milliseconds>(firstByteBy - start).count() + 1
                : 0;
            if (s.waitReadable(waitMs) <= 0)
            {
                std::cerr << "Websocket handshake: the peer sent nothing in time" << std::endl;
                return false;
            }
        }
        if (useTLS)
        {
            if (!tlsSession.handshake(s, deadline))
                return false;
        }

        std::cout << "Receiving websocket http headers..." << std::endl;
        if (!readHandshake(useTLS, deadline))
        {
            std::cerr << "error while receiving websocket handshake" << std::endl;
            sendHttp400(useTLS);
            return false;
        }

        std::string raw(readBuf.begin(), readBuf.end());
        size_t headerEnd = raw.find("\r\n\r\n");
        // Include the trailing CRLF so splitHeader keeps the last header line.
        // Bytes after the blank line stay in readBuf and are websocket frames.
        std::string head = raw.substr(0, headerEnd + 2);
        std::string rest = raw.substr(headerEnd + 4);
        readBuf.assign(rest.begin(), rest.end());
        readPos = 0;
        // Frames that came with the request are read bytes like any (pump). The reads from here on are charged as
        // the socket gives them (readCharge).
        spendReceiveCredit(readBuf.size());
        tlsReadSeen = useTLS ? tlsSession.readCounts() : TLSsession::ReadCounts{};

        std::vector<std::string> headerLines;
        splitHeader(head, headerLines);

        if (headerLines.empty())
        {
            sendHttp400(useTLS);
            return false;
        }

        // Example:
        /*
        GET /?t=tokenstring HTTP/1.1
        Host: 192.168.1.55:50005
        Connection: Upgrade
        Pragma: no-cache
        Cache-Control: no-cache
        User-Agent: Mozilla/5.0
        Upgrade: websocket
        Origin: https://192.168.1.55
        Sec-WebSocket-Version: 13
        Accept-Encoding: gzip, deflate, br, zstd
        Accept-Language: en-GB,en-US;q=0.9,en;q=0.8
        Sec-WebSocket-Key: el6Up+NwfiF2YralM2EDlg==
        Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits
        */

        std::string request = headerLines[0];
        if (request.compare(0, 4, "GET ") != 0 || request.size() < 14 ||
            request.compare(request.size() - 8, 8, "HTTP/1.1") != 0)
        {
            std::cerr << "Websocket handshake is not HTTP/1.1 GET" << std::endl;
            sendHttp400(useTLS);
            return false;
        }
        size_t pathStart = 4;
        size_t pathEnd = request.find(' ', pathStart);
        if (pathEnd == std::string::npos)
        {
            sendHttp400(useTLS);
            return false;
        }
        url = request.substr(pathStart, pathEnd - pathStart);

        host = headerValue(headerLines, "host: ");
        origin = headerValue(headerLines, "origin: ");
        std::string upgrade = headerValue(headerLines, "upgrade: ");
        std::string connection = headerValue(headerLines, "connection: ");
        std::string wsVersion = headerValue(headerLines, "sec-websocket-version: ");
        std::string wsExtensions = headerValue(headerLines, "sec-websocket-extensions: ");
        std::string webSocketKey = headerValue(headerLines, "sec-websocket-key: ");
        std::string offeredProto = headerValue(headerLines, "sec-websocket-protocol: ");

        if (!headerTokenHas(upgrade, "websocket") || !headerTokenHas(connection, "upgrade"))
        {
            std::cerr << "Websocket handshake missing Upgrade" << std::endl;
            sendHttp400(useTLS);
            return false;
        }
        if (wsVersion != "13")
        {
            std::cerr << "WS version not 13, abort handshake" << std::endl;
            sendHttp400(useTLS);
            return false;
        }
        // RFC 6455 section 4.2.1: Sec-WebSocket-Key decodes to 16 bytes.
        // base64_decode is libwebutil; decodeBase64Url asserts, which would kill the handshake thread.
        // base64_decode writes every byte its input decodes to (keyLen is only an output), so
        // the key must be the 24 characters that 16 bytes encode to before keyRaw sees it. A
        // longer key, up to the 16 KB handshake cap, wrote past keyRaw on the stack.
        std::string normalisedKey = normalizeBase64(trimWs(webSocketKey));
        if (normalisedKey.size() != 24)
        {
            std::cerr << "WS key is not 16 bytes of base64, abort handshake" << std::endl;
            sendHttp400(useTLS);
            return false;
        }
        char keyRaw[24];
        size_t keyLen = sizeof(keyRaw);
        int keyOk = base64_decode(normalisedKey.data(), normalisedKey.size(), keyRaw, &keyLen, 0);
        if (keyOk != 1 || keyLen != 16)
        {
            std::cerr << "Couldn't find WS key, abort handshake" << std::endl;
            sendHttp400(useTLS);
            return false;
        }

        if (!allowedOrigins.empty() &&
            std::find(allowedOrigins.begin(), allowedOrigins.end(), origin) == allowedOrigins.end())
        {
            originsRefused.fetch_add(1);
            std::cerr << "Websocket origin rejected" << std::endl;
            sendHttp400(useTLS);
            return false;
        }

        std::string chosenProto;
        if (!acceptSubprotocol(offeredProto, chosenProto))
        {
            std::cerr << "Websocket subprotocol rejected" << std::endl;
            sendHttp400(useTLS);
            return false;
        }

        bool offerDeflate = false;
        bool includeClientBits = false;
        bool includeServerBits = false;
        if (allowDeflate)
        {
            size_t extPos = 0;
            std::string ext = wsExtensions;
            while (extPos < ext.size())
            {
                size_t comma = ext.find(',', extPos);
                if (comma == std::string::npos)
                    comma = ext.size();
                std::string offer = trimWs(ext.substr(extPos, comma - extPos));
                extPos = comma + 1;
                std::string offerLower = asciiLower(offer);
                if (offerLower.compare(0, 18, "permessage-deflate") != 0)
                    continue;
                if (offerLower.size() > 18 && offerLower[18] != ';' && offerLower[18] != ' ' && offerLower[18] != '\t')
                    continue;

                offerDeflate = true;
                compressorStream = true;
                deCompressorStream = true;
                compressorBits = 15;
                deCompressorBits = 15;
                includeClientBits = false;
                includeServerBits = false;

                size_t semi = 0;
                while (semi < offer.size())
                {
                    size_t next = offer.find(';', semi);
                    if (next == std::string::npos)
                        next = offer.size();
                    std::string param = trimWs(offer.substr(semi, next - semi));
                    semi = next + 1;
                    std::string plow = asciiLower(param);
                    if (plow == "permessage-deflate")
                        continue;
                    auto eq = plow.find('=');
                    std::string name = eq == std::string::npos ? plow : plow.substr(0, eq);
                    std::string value = eq == std::string::npos ? "" : trimWs(param.substr(eq + 1));
                    if (name == "client_no_context_takeover")
                        deCompressorStream = false;
                    else if (name == "server_no_context_takeover")
                        compressorStream = false;
                    else if (name == "client_max_window_bits")
                    {
                        includeClientBits = true;
                        if (!parseWindowBits(value, deCompressorBits))
                        {
                            sendHttp400(useTLS);
                            return false;
                        }
                    }
                    else if (name == "server_max_window_bits")
                    {
                        includeServerBits = true;
                        if (!parseWindowBits(value, compressorBits))
                        {
                            sendHttp400(useTLS);
                            return false;
                        }
                    }
                }
                break;
            }
        }

        if (offerDeflate)
        {
            enableDeflate = true;
            if (!initDeflate())
            {
                enableDeflate = false;
                sendHttp400(useTLS);
                return false;
            }
        }

        std::string responseKey = getHandshakeResponseKey(webSocketKey + magicString);
        std::string response =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: " + responseKey + "\r\n";
        if (!chosenProto.empty())
            response += "Sec-WebSocket-Protocol: " + chosenProto + "\r\n";
        if (enableDeflate)
        {
            response += "Sec-WebSocket-Extensions: permessage-deflate";
            if (includeClientBits)
                response += "; client_max_window_bits=" + std::to_string(deCompressorBits);
            if (includeServerBits)
                response += "; server_max_window_bits=" + std::to_string(compressorBits);
            if (!deCompressorStream)
                response += "; client_no_context_takeover";
            if (!compressorStream)
                response += "; server_no_context_takeover";
            response += "\r\n";
        }
        response += "\r\n";

        std::cout << "Sending websocket handshake response..." << std::endl;
        if (!sendHttp(response, useTLS, deadline))
        {
            std::cerr << "error while sending websocket handshake response" << std::endl;
            return false;
        }
        return true;
    }

    void close(bool useTLS, bool clean = true)
    {
        std::cout << "WebsocketConnection close" << std::endl;
        if (!s.isValid())
        {
            compressor.reset();
            deCompressor.reset();
            enableDeflate = false;
            return;
        }

        if (clean && !closeFrameSent)
            sendCloseFrame(kCloseNormal, useTLS);

        if (useTLS)
            tlsSession.close(clean);

        // Bytes the peer sent that were never read would turn the close into a reset, which drops what the socket has
        // not yet sent, the Close frame and close_notify included: a clean close reads them away first, up to 64 KB.
        if (clean)
            discardUnreadInput();

        compressor.reset();
        deCompressor.reset();
        enableDeflate = false;
        s.close(clean);
    }
};

const std::string websocketConnection::magicString = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
