#pragma once

#include "libsocket/EventWait.h"
#include "WebsocketConnection.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cassert>
#include <deque>
#include <iostream>
#include <map>
#include <memory>
#include <queue>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

class websocketServer
{
	struct HandshakeJob
	{
		class socket ss;
		std::string address;
		std::string host;
		std::chrono::steady_clock::time_point accepted;
	};

	class socket listeningSocket;
	// The listening thread waits here for a pending connection, and close() wakes it with wakeup(). Only that
	// thread touches listeningSocket until it has joined: closing the descriptor or shutting it down from
	// close() raced the thread's own use of it, and neither wakes a blocked accept() on every platform.
	EventWait listenWait;
	std::thread listeningThread;
    std::thread messagingThread;

    std::mutex connectionsMutex;
	std::unordered_map<uint32_t, websocketConnection> connections;
	// Peer address captured at accept, keyed by connection id. The handshake
	// callback runs before the connection is inserted, so the address has to
	// be stored first.
	std::unordered_map<uint32_t, std::string> peerByConn;
    std::mutex connectionsToBeClosedMutex;
    std::queue<std::pair<uint32_t, bool> > connectionsToBeClosed; // connection id, close clean

    std::mutex sendMessageQueueMutex;
    std::condition_variable sendCv;
    std::queue<std::pair<uint32_t, std::unique_ptr<websocketMessage> > > sendMessageQueue;
    // What this server's connections read and wrote, its send queue's depth and its handshakes (traffic()).
    websocketTraffic trafficCounters;
    std::mutex receiveMessageQueueMutex;
    std::queue<std::pair<uint32_t, std::unique_ptr<websocketMessage> > > receiveMessageQueue;
    // Messages received for a connection and not yet taken by the app (popMessageReceived). A connection past
    // either limit is left out of turns until the app has taken half of them, so a peer that sends faster than
    // the app takes cannot grow the queue without bound; 0 turns a limit off (setMaxUndelivered). Guarded by
    // receiveMessageQueueMutex, like toResume: the paused connections the app has caught up with.
    struct Undelivered
    {
        size_t messages = 0;
        size_t bytes = 0;
        bool paused = false;
    };
    static constexpr size_t kDefaultMaxUndeliveredMessages = 3000;
    static constexpr size_t kDefaultMaxUndeliveredBytes = 32u * 1024u * 1024u;
    std::unordered_map<uint32_t, Undelivered> undelivered;
    std::vector<uint32_t> toResume;
    size_t maxUndeliveredMessages = kDefaultMaxUndeliveredMessages;
    size_t maxUndeliveredBytes = kDefaultMaxUndeliveredBytes;

	std::atomic<bool> running{true};
    bool useTLS = false;
    bool permitDeflate = true;
    std::atomic<int> keepaliveIntervalMs{kKeepaliveIntervalMs};
    uint32_t maxFramePayload = kMaxFramePayload;
    uint32_t maxMessageBytes = kMaxMessageBytes;
    // Message cap a new connection starts with; 0 means maxMessageBytes. An owner
    // that authenticates connections starts them small and raises each one with
    // its budget (setConnectionReceiveBudget with a cap), so a client that never
    // authenticates cannot make the server buffer a maxMessageBytes message.
    uint32_t initialMaxMessageBytes = 0;
    // Caps on one text and on one binary message, after inflation (setMaxMessageBytesByType); 0 means none
    // beyond the message cap.
    uint32_t maxTextMessageBytes = 0;
    uint32_t maxBinaryMessageBytes = 0;
    // Startup settings for new connections: setHandshakeFirstByteMs, setHandshakeTimeoutMs, setMessageArrival,
    // setReceiveBudget. Each is off, or as it was before it existed, until the owner sets it.
    int handshakeFirstByteMs = 0;
    int handshakeTimeoutMs = kHandshakeTimeoutMs;
    int arrivalGraceMs = 0;
    uint32_t minArrivalBytesPerSec = 0;
    uint64_t receiveBurstBytes = 0;
    uint64_t receiveBytesPerSec = 0;
    // What the owner gave open connections (setConnectionReceiveBudget): a budget, and with it, when not 0, a message
    // cap. The receive thread, the only thread that touches a published connection's budget, takes both over at once
    // between two turns, so each message is inflated and charged under one cap and one budget. Under
    // connectionsMutex.
    struct connectionHandOver
    {
        std::shared_ptr<websocketReceiveBudget> budget;
        uint32_t maxMessageBytes = 0;
    };
    std::unordered_map<uint32_t, connectionHandOver> budgetHandOver;
    // The paused connections of each receive budget, in the order they paused. A line gives one turn at a time, to
    // its first connection, while its budget has credit: serviceTimers() gives one on each pass, and the end of each
    // turn the line gave gives the next (nextLineTurnLocked), so a turn is given only once the one before it has been
    // charged. The connection keeps its place until it takes the turn, and keeps it after a turn that found the
    // credit gone. While a line waits, no other connection of its budget reads: one with something to read joins the
    // back of the line. It woke every paused connection of a budget at each pass at first, and once the first reader
    // had spent the credit the rest were paused again unread (review gateway-4-5, H1); then as many as the credit
    // could start a read for, which wasted the turns after the first long read and sent those connections to the back
    // of the line, while connections that were not paused read past it (review gateway-5, M1 and L1). A line holds
    // its budget, so the budget's address stays its key. Under connectionsMutex.
    struct parkedLine
    {
        std::shared_ptr<websocketReceiveBudget> budget;
        std::map<uint64_t, uint32_t> byTicket;
        // Turns given and not yet taken: one at most.
        uint32_t turnsOut = 0;
    };
    std::unordered_map<const websocketReceiveBudget*, parkedLine> parkedByBudget;
    uint64_t parkTickets = 0;
    // Connections closeConnection(c, false) found in a turn or a send: they begin to drain when it ends, as
    // deferredClose. Under connectionsMutex.
    std::unordered_set<uint32_t> deferredDrain;
    // Connections draining now (beginDrainLocked to finishCloseLocked): while any does, the receive thread's wait
    // ends at least each kTimerServiceIntervalMs, so serviceTimers() ends a drain at its deadline.
    std::atomic<uint32_t> drainingNow{0};
    // Drains in flight per owner, kMaxDrainsPerOwner at most (beginDrainLocked): by the budget the owner gave the
    // connection (one account's, or one address's), or, for a connection on no budget of the owner's, by its peer's
    // host (handshakeHostKey). A budget is known by its control block, which a weak_ptr keeps from being reused while
    // a drain counts against it; the drain holds no budget, so the budget's use count is the owner's alone. Under
    // connectionsMutex.
    struct drainOwner
    {
        std::weak_ptr<websocketReceiveBudget> budget;
        std::string host;
    };
    std::map<std::weak_ptr<websocketReceiveBudget>, uint32_t, std::owner_less<std::weak_ptr<websocketReceiveBudget> > >
        drainsByBudget;
    std::unordered_map<std::string, uint32_t> drainsByHost;
    std::unordered_map<uint32_t, drainOwner> drainOwnerOf;
    std::vector<std::string> subprotocols;
    std::vector<std::string> allowedOrigins;

    bool (*acceptConnectionCallback)(uint32_t, const std::string&, void*) = nullptr;
    void* acceptConnectionCallbackDataPtr = nullptr;
    void (*messageReceivedHook)(void*) = nullptr;
    void* messageReceivedHookData = nullptr;

    // Messages the receive thread takes from one connection before it serves the next (see handleMessaging).
    static constexpr uint32_t kMaxMessagesPerTurn = 32;
    // Keepalives and close timeouts are checked at most this often.
    static constexpr int kTimerServiceIntervalMs = 100;

    EventWait waitSet;
    std::unordered_map<uint32_t, std::unique_ptr<std::mutex> > connIoMutex;
    std::unordered_set<uint32_t> recvInFlight;
    std::unordered_set<uint32_t> sendInFlight;
    std::atomic<uint32_t> nextConnId{0};
    uint32_t maxConnections = 500000;

    // One host's handshakes: the ones running and the ones waiting their turn.
    struct HandshakeHost
    {
        std::deque<HandshakeJob> waiting;
        uint32_t running = 0;
        // In readyHosts: a job is waiting and a running slot is free.
        bool ready = false;
    };

    std::mutex handshakeMutex;
    std::condition_variable handshakeCv;
    // A handshake holds its thread for its round trips (TLS, then the HTTP request), about
    // half a second on a slow link, and the threads sleep in poll meanwhile. Sixteen let a
    // gateway finish a few dozen handshakes a second, so a reconnect after a restart queued
    // for minutes.
    static const int kHandshakeThreadCount = 64;
    std::thread handshakeThreads[kHandshakeThreadCount];
    // Every handshake ends within kHandshakeTimeoutMs, but a host that opened sockets and
    // sent nothing held every thread until then, and the sockets it kept opening queued
    // ahead of everyone else's. A host now runs a few handshakes at a time, the threads take
    // hosts in turn, and the host's other sockets wait in its own line.
    static const uint32_t kMaxRunningHandshakesPerHost = 4;
    // A line of 256 let sixteen hosts that hold silent sockets fill all 4096 places, and every other client
    // was refused. setMaxWaitingHandshakesPerHost() changes it.
    static constexpr size_t kDefaultMaxWaitingHandshakesPerHost = 16;
    size_t maxWaitingHandshakesPerHost = kDefaultMaxWaitingHandshakesPerHost;
    static const size_t kMaxPendingHandshakes = 4096;
    // A failed accept() that leaves the connection pending (out of descriptors) keeps the listening socket
    // readable; the listening thread stops watching it for this long after a second failure in a row.
    static constexpr int kAcceptRetryMs = 100;
    std::unordered_map<std::string, HandshakeHost> handshakeHosts;
    // Hosts with a handshake to start, in turn order.
    std::deque<std::string> readyHosts;
    // Handshakes waiting or running, all hosts.
    size_t handshakesPending = 0;

    // The host of an accept address ("AF ipv4 203.0.113.8:40000"): the port is dropped. An
    // IPv6 host is keyed by its /64, which one subscriber holds whole, and an IPv4 address
    // carried in IPv6 (::ffff:a.b.c.d on a dual-stack listener) by that IPv4 address.
    static std::string handshakeHostKey(const std::string& address)
    {
        const size_t space = address.rfind(' ');
        std::string host = space == std::string::npos ? address : address.substr(space + 1);
        const size_t colon = host.rfind(':');
        if (colon != std::string::npos)
            host.resize(colon);
        if (address.find(" ipv6 ") == std::string::npos)
            return host;
        in6_addr parsed{};
        if (inet_pton(AF_INET6, host.c_str(), &parsed) != 1)
            return host;
        if (IN6_IS_ADDR_V4MAPPED(&parsed))
            return host.substr(host.rfind(':') + 1);
        static const char kHex[] = "0123456789abcdef";
        std::string key = "ipv6/64 ";
        for (int i = 0; i < 8; ++i)
        {
            key.push_back(kHex[parsed.s6_addr[i] >> 4]);
            key.push_back(kHex[parsed.s6_addr[i] & 0x0f]);
        }
        return key;
    }

    // Puts a host in line when it has a job waiting and a running slot free. Caller holds
    // handshakeMutex.
    void queueHostLocked(const std::string& key, HandshakeHost& host)
    {
        if (host.ready || host.waiting.empty() || host.running >= kMaxRunningHandshakesPerHost)
            return;
        host.ready = true;
        readyHosts.push_back(key);
    }

    // Takes one finished handshake off its host. True when that put the host back in line,
    // so a thread should wake for it. Caller holds handshakeMutex.
    bool finishHandshakeLocked(const std::string& key)
    {
        if (handshakesPending > 0)
            handshakesPending -= 1;
        auto found = handshakeHosts.find(key);
        if (found == handshakeHosts.end())
            return false;
        HandshakeHost& host = found->second;
        if (host.running > 0)
            host.running -= 1;
        if (host.running == 0 && host.waiting.empty())
        {
            handshakeHosts.erase(found);
            return false;
        }
        const bool wasReady = host.ready;
        queueHostLocked(key, host);
        return !wasReady && host.ready;
    }

    uint32_t pickID()
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        uint32_t idCandidate = connections.size();
        bool found = true;
        while (found)
        {
            found = connections.find(idCandidate) != connections.end();

            if (found)
            {
                idCandidate++;
            }
        }
        return idCandidate;
    }

    std::unordered_set<uint32_t> reservedConnIds;
    std::unordered_map<uint32_t, bool> deferredClose;

    uint32_t allocConnIdLocked()
    {
        for (uint32_t n = 0; n < 0x00FFFFFFu; ++n)
        {
            uint32_t id = nextConnId.fetch_add(1) & 0x00FFFFFFu;
            if (connections.find(id) == connections.end() && reservedConnIds.find(id) == reservedConnIds.end())
            {
                reservedConnIds.insert(id);
                return id;
            }
            (void)n;
        }
        uint32_t id = nextConnId.fetch_add(1) & 0x00FFFFFFu;
        reservedConnIds.insert(id);
        return id;
    }

    // A close that does not drain: clean as closeConnection(c, true); otherwise the socket goes at once, as for a
    // connection that ended (cleanUpConnections), a draining one included.
    void closeConnectionNow(uint32_t c, bool clean)
    {
        std::cout << "WebsocketServer close" << std::endl;

        std::lock_guard<std::mutex> guard(connectionsMutex);
        if (recvInFlight.find(c) != recvInFlight.end() || sendInFlight.find(c) != sendInFlight.end())
        {
            deferredClose[c] = clean;
            return;
        }
        auto it = connections.find(c);
        if (it == connections.end())
            return;
        if (it->second.isDraining())
        {
            finishCloseLocked(c, false);
            return;
        }
        int rc = it->second.beginLocalClose(useTLS, clean);
        if (it->second.isOpen() && it->second.hasPendingSend())
            it->second.noteWriteInterest(waitSet, c, true);
        if (rc == kCloseQuiet)
            finishCloseLocked(c, false);
    }

    void finishCloseLocked(uint32_t c, bool clean)
    {
        // A drain, begun or waiting for a turn or a send to end, gives its owner's count back.
        releaseDrainLocked(c);
        auto it = connections.find(c);
        if (it == connections.end())
        {
            reservedConnIds.erase(c);
            deferredClose.erase(c);
            deferredDrain.erase(c);
            peerByConn.erase(c);
            return;
        }
        waitSet.remove(c);
        if (it->second.isDraining())
            drainingNow.fetch_sub(1);
        it->second.close(useTLS, clean);
        unparkLocked(it->second);
        connections.erase(it);
        peerByConn.erase(c);
        connIoMutex.erase(c);
        reservedConnIds.erase(c);
        deferredClose.erase(c);
        deferredDrain.erase(c);
        budgetHandOver.erase(c);
    }

    // Gives a connection the budget the owner set for it (setConnectionReceiveBudget), and the cap that came with
    // it, if they wait. Receive thread, under connectionsMutex.
    void takeBudgetHandOverLocked(uint32_t c, websocketConnection& conn)
    {
        if (budgetHandOver.empty())
            return;
        auto it = budgetHandOver.find(c);
        if (it == budgetHandOver.end())
            return;
        // A draining connection takes no budget again: it would be read on it (review gateway-5b, L2).
        if (conn.isDraining())
        {
            budgetHandOver.erase(it);
            return;
        }
        const bool parked = conn.parkedTicket() != 0;
        unparkLocked(conn);
        conn.setSharedReceiveBudget(std::move(it->second.budget));
        if (it->second.maxMessageBytes != 0)
            conn.setLimits(0, it->second.maxMessageBytes);
        budgetHandOver.erase(it);
        // A paused connection waits at the back of its new budget's line.
        if (parked)
            parkLocked(c, conn);
    }

    // Puts a paused connection at the back of its budget's line, once. One with no budget waits for the app alone
    // (popMessageReceived gives it its turn). Under connectionsMutex.
    void parkLocked(uint32_t c, websocketConnection& conn)
    {
        const std::shared_ptr<websocketReceiveBudget>& budget = conn.sharedReceiveBudget();
        if (conn.parkedTicket() != 0 || !conn.isReadPaused() || !budget || conn.isDraining())
            return;
        parkedLine& line = parkedByBudget[budget.get()];
        if (!line.budget)
            line.budget = budget;
        parkTickets += 1;
        line.byTicket.emplace(parkTickets, c);
        conn.setParkedTicket(parkTickets);
    }

    // Takes a connection out of its budget's line, with the turn it was given if it has not taken it. Under
    // connectionsMutex.
    void unparkLocked(websocketConnection& conn)
    {
        const uint64_t ticket = conn.parkedTicket();
        if (ticket == 0)
            return;
        const bool heldTurn = conn.holdsLineTurn();
        conn.setParkedTicket(0);
        conn.setLineTurn(false);
        auto it = parkedByBudget.find(conn.sharedReceiveBudget().get());
        if (it == parkedByBudget.end())
            return;
        if (heldTurn && it->second.turnsOut > 0)
            it->second.turnsOut -= 1;
        it->second.byTicket.erase(ticket);
        if (it->second.byTicket.empty())
            parkedByBudget.erase(it);
    }

    // Gives the first connection of a line its turn: true, with its id in `id` (0 is an id too). It keeps its place
    // until it takes the turn (takeLineTurnLocked). Under connectionsMutex.
    bool giveLineTurnLocked(parkedLine& line, uint32_t& id)
    {
        if (line.byTicket.empty())
            return false;
        auto first = line.byTicket.begin();
        auto found = connections.find(first->second);
        // Not reached: a connection leaves its line before it is erased (finishCloseLocked).
        if (found == connections.end())
        {
            line.byTicket.erase(first);
            return false;
        }
        found->second.setLineTurn(true);
        line.turnsOut += 1;
        lineTurnsGiven.fetch_add(1, std::memory_order_relaxed);
        id = first->second;
        return true;
    }

    // A connection takes the turn its line gave it: true when it holds one. It keeps its place in the line until the
    // turn ends. Under connectionsMutex.
    bool takeLineTurnLocked(websocketConnection& conn)
    {
        if (!conn.holdsLineTurn())
            return false;
        conn.setLineTurn(false);
        auto it = parkedByBudget.find(conn.sharedReceiveBudget().get());
        if (it != parkedByBudget.end() && it->second.turnsOut > 0)
            it->second.turnsOut -= 1;
        return true;
    }

    // Whether paused connections of this connection's budget wait in a line: then it reads only when the line gives
    // it a turn. Under connectionsMutex.
    bool lineWaitsLocked(const websocketConnection& conn) const
    {
        const websocketReceiveBudget* key = conn.sharedReceiveBudget().get();
        return key != nullptr && parkedByBudget.find(key) != parkedByBudget.end();
    }

    // The next turn of a budget's line, given at the end of the line's turn that read (or found nothing to read, and
    // left the line): true, with its first connection's id in `id`; none when the line has a turn out, its budget has
    // no credit, or there is no line. The read was charged by then, so the line gives turns one after another while
    // the credit lasts and none that it cannot pay for. Under connectionsMutex.
    bool nextLineTurnLocked(const websocketReceiveBudget* key, uint32_t& id)
    {
        if (key == nullptr)
            return false;
        auto it = parkedByBudget.find(key);
        if (it == parkedByBudget.end() || it->second.turnsOut != 0 ||
            it->second.budget->available(std::chrono::steady_clock::now()) < 0)
            return false;
        return giveLineTurnLocked(it->second, id);
    }

    // On each pass, one turn for each line whose budget has credit and that has none out (nextLineTurnLocked gives
    // the rest), however many connections wait in it. The receive loop takes every turn given before this pass:
    // those of the pass before it right after its wait, and those a turn's end gave in the same walk. One still out
    // now was lost, and the line would wait for ever on it: it goes. Under connectionsMutex.
    void takeTurnsFromLinesLocked(std::chrono::steady_clock::time_point now, std::vector<uint32_t>& turns)
    {
        for (auto it = parkedByBudget.begin(); it != parkedByBudget.end();)
        {
            parkedLine& line = it->second;
            if (line.turnsOut != 0)
            {
                for (auto& waiting : line.byTicket)
                {
                    auto held = connections.find(waiting.second);
                    if (held != connections.end())
                        held->second.setLineTurn(false);
                }
                line.turnsOut = 0;
            }
            uint32_t id = 0;
            if (!line.byTicket.empty() && line.budget->available(now) >= 0 && giveLineTurnLocked(line, id))
                turns.push_back(id);
            if (line.byTicket.empty())
                it = parkedByBudget.erase(it);
            else
                ++it;
        }
    }

    // Who a drain counts against: the budget the owner gave the connection, or handed it and the receive thread has
    // not taken over yet; otherwise (the server's own startup budget, or none) its peer's host. Under connectionsMutex.
    drainOwner drainOwnerLocked(uint32_t c, const websocketConnection& conn)
    {
        drainOwner owner;
        auto handOver = budgetHandOver.find(c);
        if (handOver != budgetHandOver.end())
            owner.budget = handOver->second.budget;
        else if (conn.hasOwnerBudget())
            owner.budget = conn.sharedReceiveBudget();
        if (owner.budget.expired())
        {
            auto peer = peerByConn.find(c);
            owner.host = "host " + (peer == peerByConn.end() ? std::string() : handshakeHostKey(peer->second));
        }
        return owner;
    }

    // Counts a drain against its owner: false when the owner has kMaxDrainsPerOwner in flight already. Under
    // connectionsMutex.
    bool claimDrainLocked(const drainOwner& owner)
    {
        uint32_t& count = owner.budget.expired() ? drainsByHost[owner.host] : drainsByBudget[owner.budget];
        if (count >= kMaxDrainsPerOwner)
            return false;
        count += 1;
        return true;
    }

    // Whether the owner may still move this connection onto a budget: not once it is gone or closeConnection(c,
    // false) ended it (review gateway-5b, L2). Under connectionsMutex.
    bool budgetCanMoveLocked(uint32_t c) const
    {
        auto it = connections.find(c);
        return it != connections.end() && !it->second.isDraining() && deferredDrain.find(c) == deferredDrain.end();
    }

    // A drain ends: its owner's count goes down. Under connectionsMutex.
    void releaseDrainLocked(uint32_t c)
    {
        auto it = drainOwnerOf.find(c);
        if (it == drainOwnerOf.end())
            return;
        const drainOwner& owner = it->second;
        if (!owner.host.empty())
        {
            auto counted = drainsByHost.find(owner.host);
            if (counted != drainsByHost.end() && --counted->second == 0)
                drainsByHost.erase(counted);
        }
        else
        {
            auto counted = drainsByBudget.find(owner.budget);
            if (counted != drainsByBudget.end() && --counted->second == 0)
                drainsByBudget.erase(counted);
        }
        drainOwnerOf.erase(it);
    }

    // closeConnection(c, false) on a connection that no turn or send holds, or at the end of the one that did: it
    // drains (websocketConnection::beginDrain), out of its line and with no budget to come. A drain is bounded three
    // ways (review gateway-5b, M1), and past any of them the connection ends at once, as at 5f6f68a: its owner has at
    // most kMaxDrainsPerOwner in flight (claimDrainLocked); it holds at most kMaxDrainUnsentBytes unsent (here, at the
    // end of each send, and at each timer pass); and one that sent nothing over a timer pass ends at the next
    // (drainStalled). So one account, or one address, holds at most kMaxDrainsPerOwner draining sockets, whatever its
    // peers do, each for kCloseHandshakeTimeoutMs and a pass at most. The drain was counted against its owner when it
    // was asked for (closeConnection), so one that waits for a turn or a send to end counts too. Under
    // connectionsMutex.
    void beginDrainLocked(uint32_t c, websocketConnection& conn)
    {
        budgetHandOver.erase(c);
        unparkLocked(conn);
        conn.beginDrain(waitSet, c);
        drainingNow.fetch_add(1);
        if (conn.drainOverfull())
            finishCloseLocked(c, false);
    }

    // At the end of a turn or a send: a drain asked for meanwhile begins, once nothing holds the connection.
    void applyDeferredDrainLocked(uint32_t c)
    {
        if (recvInFlight.find(c) != recvInFlight.end() || sendInFlight.find(c) != sendInFlight.end())
            return;
        if (deferredDrain.erase(c) == 0)
            return;
        auto it = connections.find(c);
        if (it != connections.end())
            beginDrainLocked(c, it->second);
    }

    // A draining connection with nothing left to send ends: a Close frame, close_notify and a FIN (close(useTLS,
    // true)); one that holds more than kMaxDrainUnsentBytes unsent ends at once. One that a turn or a send holds is
    // checked again at its end. Under connectionsMutex.
    void endDrainedLocked(uint32_t c)
    {
        if (recvInFlight.find(c) != recvInFlight.end() || sendInFlight.find(c) != sendInFlight.end())
            return;
        auto it = connections.find(c);
        if (it == connections.end())
            return;
        if (it->second.drained())
            finishCloseLocked(c, true);
        else if (it->second.drainOverfull())
            finishCloseLocked(c, false);
    }

    // The send thread reached the close closeConnection(c, false) queued: what the app queued before it is written,
    // or waits in pendingOut for the socket. An id comes back only after 2^24 others, so the close is this
    // connection's. Under connectionsMutex.
    void closeAfterSendsLocked(uint32_t c)
    {
        auto it = connections.find(c);
        if (it == connections.end() || (!it->second.isDraining() && deferredDrain.find(c) == deferredDrain.end()))
            return;
        it->second.noteSendsQueued();
        endDrainedLocked(c);
    }

    // The calling thread's id in hex. Formatted on a local stream: std::hex on std::cout changed the
    // shared stream's flags while the other server threads print.
    static std::string threadIdHex()
    {
        std::ostringstream id;
        id << std::hex << std::this_thread::get_id();
        return id.str();
    }

	static void listenToConnections(websocketServer* thisPtr, const std::string& address, int port)
	{
#ifndef _WIN32
        pthread_setname_np(pthread_self(), "Listening thread");
#endif

        std::cout << "Listening thread started: " << threadIdHex() << std::endl;

        std::cout << "Secure mode: " << (thisPtr->useTLS ? "ON" : "OFF") << std::endl;
        std::cout << "Deflate: " << (thisPtr->permitDeflate ? "ON" : "OFF") << std::endl;
        std::cout << "Binding to: " << address << ":" << port << std::endl;

        WaitResult ready[1];
        bool listening = false;
        while (thisPtr->running)
        {
            if (thisPtr->listeningSocket.bind(address, port) == 0 && thisPtr->listeningSocket.listen() == 0)
            {
                // Marks the socket non-blocking: accept() runs only after the wait says one is pending.
                thisPtr->listenWait.add(thisPtr->listeningSocket, 0);
                listening = true;
                std::cout << "Listening... " << std::endl;
                break;
            }
            // A socket that bound but did not listen would fail every later bind with EINVAL.
            thisPtr->listeningSocket.close(false);

            //likely socket is still in use
            std::cerr << "address already in use, retrying..." << std::endl;
            // Waits a second for the next try, or less when close() wakes the wait.
            thisPtr->listenWait.wait(ready, 1, 1000);
        }

        int failedAccepts = 0;
		while (listening && thisPtr->running)
		{
            // A pending connection, or close()'s wakeup, which wait() drains and does not report.
            if (thisPtr->listenWait.wait(ready, 1, -1) <= 0)
                continue;

            std::string newAddress;
            class socket ss = thisPtr->listeningSocket.accept(&newAddress);

            if (ss.isValid())
            {
                failedAccepts = 0;
                // Sockets inherit the listener's O_NONBLOCK on Darwin and Windows; the handshake expects a
                // blocking one, as accept() returns it on Linux.
                ss.setNonBlocking(false);
                std::cout << "Accepted: " << newAddress << std::endl;

                if (thisPtr->hasConnections() && thisPtr->connectionCount() >= thisPtr->maxConnections)
                {
                    std::cerr << "Too many connections " << thisPtr->connectionCount() << "/" << thisPtr->maxConnections << std::endl;
                    ss.close(false);
                    continue;
                }

                const std::string key = handshakeHostKey(newAddress);
                bool queued = false;
                {
                    std::lock_guard<std::mutex> guard(thisPtr->handshakeMutex);
                    HandshakeHost& host = thisPtr->handshakeHosts[key];
                    if (thisPtr->handshakesPending < kMaxPendingHandshakes &&
                        host.waiting.size() < thisPtr->maxWaitingHandshakesPerHost)
                    {
                        HandshakeJob job;
                        job.ss = std::move(ss);
                        job.address = newAddress;
                        job.host = key;
                        job.accepted = std::chrono::steady_clock::now();
                        host.waiting.push_back(std::move(job));
                        thisPtr->handshakesPending += 1;
                        thisPtr->queueHostLocked(key, host);
                        queued = true;
                    }
                    else if (host.running == 0 && host.waiting.empty())
                        thisPtr->handshakeHosts.erase(key);
                }
                if (!queued)
                {
                    std::cerr << "Too many handshakes waiting, refusing " << newAddress << std::endl;
                    ss.close(false);
                    continue;
                }
                thisPtr->handshakeCv.notify_one();
            }
            // An invalid handle means nothing was pending after all (a spurious wake, or the client reset
            // first): accept() returns would-block then, and it has already logged any other error. An error
            // such as EMFILE leaves the connection pending, and the wait returned at once: this loop spun and
            // logged. A second failure in a row now waits kAcceptRetryMs with the socket unwatched, or less
            // when close() wakes the wait.
            else if (++failedAccepts >= 2)
            {
                thisPtr->listenWait.modify(0, false, false);
                thisPtr->listenWait.wait(ready, 1, kAcceptRetryMs);
                thisPtr->listenWait.modify(0, true, false);
            }
		}
	}

    static void handshakeWorker(websocketServer* thisPtr)
    {
#ifndef _WIN32
        pthread_setname_np(pthread_self(), "Handshake");
#endif

        while (thisPtr->running)
        {
            HandshakeJob job;
            {
                std::unique_lock<std::mutex> lock(thisPtr->handshakeMutex);
                thisPtr->handshakeCv.wait(lock, [thisPtr]()
                {
                    return !thisPtr->readyHosts.empty() || !thisPtr->running;
                });
                if (!thisPtr->running)
                    return;
                const std::string key = std::move(thisPtr->readyHosts.front());
                thisPtr->readyHosts.pop_front();
                auto found = thisPtr->handshakeHosts.find(key);
                if (found == thisPtr->handshakeHosts.end())
                    continue;
                HandshakeHost& host = found->second;
                host.ready = false;
                if (host.waiting.empty())
                    continue;
                job = std::move(host.waiting.front());
                host.waiting.pop_front();
                host.running += 1;
                // Behind every other host that is waiting, if it has more.
                thisPtr->queueHostLocked(key, host);
            }

            std::cout << "Handshake..." << std::endl;

            websocketConnection c(std::move(job.ss));
            std::chrono::steady_clock::time_point firstByteBy{};
            int timeoutMs = kHandshakeTimeoutMs;
            {
                std::lock_guard<std::mutex> guard(thisPtr->connectionsMutex);
                const uint32_t startBytes =
                    thisPtr->initialMaxMessageBytes != 0 ? thisPtr->initialMaxMessageBytes : thisPtr->maxMessageBytes;
                c.setLimits(thisPtr->maxFramePayload, startBytes);
                c.setTypeLimits(thisPtr->maxTextMessageBytes, thisPtr->maxBinaryMessageBytes);
                c.setSubprotocols(thisPtr->subprotocols);
                c.setAllowedOrigins(thisPtr->allowedOrigins);
                c.setArrival(thisPtr->arrivalGraceMs, thisPtr->minArrivalBytesPerSec);
                c.setReceiveBudget(thisPtr->receiveBurstBytes, thisPtr->receiveBytesPerSec);
                if (thisPtr->handshakeFirstByteMs > 0)
                    firstByteBy = job.accepted + std::chrono::milliseconds(thisPtr->handshakeFirstByteMs);
                timeoutMs = thisPtr->handshakeTimeoutMs;
            }

            c.setTraffic(&thisPtr->trafficCounters);
            const auto shakeStart = std::chrono::steady_clock::now();
            const bool shaken = c.handshake(thisPtr->useTLS, thisPtr->permitDeflate, firstByteBy, timeoutMs);
            if (shaken)
            {
                const auto took = std::chrono::steady_clock::now() - shakeStart;
                const int64_t micros = std::chrono::duration_cast<std::chrono::microseconds>(took).count();
                const uint64_t us = micros > 0 ? (uint64_t)micros : 0;
                websocketTraffic& t = thisPtr->trafficCounters;
                t.handshakesOk.fetch_add(1, std::memory_order_relaxed);
                t.handshakeMicrosSum.fetch_add(us, std::memory_order_relaxed);
                t.handshakeMicros[websocketTraffic::handshakeBucket(us)].fetch_add(1, std::memory_order_relaxed);
            }
            else
                thisPtr->trafficCounters.handshakesFailed.fetch_add(1, std::memory_order_relaxed);
            // The slot is given back however the handshake ended. Past this point it is a
            // connection, which maxConnections bounds.
            bool hostReady = false;
            {
                std::lock_guard<std::mutex> guard(thisPtr->handshakeMutex);
                hostReady = thisPtr->finishHandshakeLocked(job.host);
            }
            if (hostReady)
                thisPtr->handshakeCv.notify_one();

            if (!shaken)
            {
                std::cout << "Handshake failed" << std::endl;
                // No WebSocket Close frame: the peer never upgraded, and it read the frame's bytes as data.
                c.close(thisPtr->useTLS, false);
                continue;
            }

            std::cout << "Handshake successful" << std::endl;

            // Frames that came with the handshake: one turn's worth here, and a turn on the receive thread for the
            // rest, where the turn and pause limits apply. Draining them all here queued every frame of the first
            // read, whatever the limits. A message that uses up the receive budget ends the drain too: the rest
            // waits for the budget (a socket that sent its frames with the upgrade took a whole turn's worth
            // whatever its budget).
            std::vector<std::unique_ptr<websocketMessage> > early;
            bool earlySpent = false;
            while (c.hasBufferedInput() && early.size() < kMaxMessagesPerTurn && !earlySpent)
            {
                std::unique_ptr<websocketMessage> m(new websocketMessage());
                int drained = c.pump(*m, thisPtr->useTLS, false);
                if (drained > 0)
                {
                    earlySpent = c.spendMessageCredit(*m);
                    early.push_back(std::move(m));
                }
                else
                    break;
            }
            const bool earlyLeft = (early.size() == kMaxMessagesPerTurn || earlySpent) && c.hasBufferedInput();

            std::string url = c.getURL();
            uint32_t id = 0;
            bool room = false;
            {
                std::lock_guard<std::mutex> guard(thisPtr->connectionsMutex);
                // The place is taken before the accept callback runs, counting the handshakes that hold one, so a
                // connection the callback admits is always kept: the app never tracks one this server then refuses
                // at maxConnections.
                room = thisPtr->connections.size() + thisPtr->reservedConnIds.size() < thisPtr->maxConnections;
                if (room)
                {
                    id = thisPtr->allocConnIdLocked();
                    thisPtr->peerByConn[id] = job.address;
                }
            }
            if (!room)
            {
                std::cerr << "Too many connections " << thisPtr->connectionCount() << "/" << thisPtr->maxConnections << std::endl;
                c.close(thisPtr->useTLS);
                continue;
            }

            if(!thisPtr->acceptConnectionCallback ||
                (thisPtr->acceptConnectionCallback &&
                thisPtr->acceptConnectionCallback(id, url, thisPtr->acceptConnectionCallbackDataPtr)))
            {
                bool inserted = false;
                {
                    std::lock_guard<std::mutex> guard(thisPtr->connectionsMutex);
                    if (thisPtr->connections.size() >= thisPtr->maxConnections)
                    {
                        std::cerr << "Too many connections " << thisPtr->connections.size() << "/" << thisPtr->maxConnections << std::endl;
                        thisPtr->reservedConnIds.erase(id);
                        thisPtr->peerByConn.erase(id);
                    }
                    else
                    {
                        auto added = thisPtr->connections.emplace(id, std::move(c));
                        assert(added.second);
                        added.first->second.addToWaitSet(thisPtr->waitSet, id);
                        thisPtr->connIoMutex[id] = std::unique_ptr<std::mutex>(new std::mutex());
                        thisPtr->reservedConnIds.erase(id);
                        inserted = true;
                    }
                }
                if (inserted)
                {
                    for (size_t i = 0; i < early.size(); ++i)
                        thisPtr->pushMessageReceived(std::make_pair(id, std::move(early[i])));
                    if (earlyLeft)
                    {
                        {
                            std::lock_guard<std::mutex> guard(thisPtr->receiveMessageQueueMutex);
                            thisPtr->toResume.push_back(id);
                        }
                        thisPtr->waitSet.wakeup();
                    }
                }
                else
                    c.close(thisPtr->useTLS);
            }
            else 
            {
                std::cerr << "Accept callback declined, close connection" << std::endl;
                {
                    std::lock_guard<std::mutex> guard(thisPtr->connectionsMutex);
                    thisPtr->reservedConnIds.erase(id);
                    thisPtr->peerByConn.erase(id);
                }
                c.close(thisPtr->useTLS);
            }
        }
    }

    static void handleMessaging(websocketServer* thisPtr)
    {
#ifndef _WIN32
        pthread_setname_np(pthread_self(), "Messaging thread");
#endif

        std::cout << "Messaging thread started: " << threadIdHex() << std::endl;

        assert(thisPtr);

        std::thread receiveThread([&]()
            {
#ifndef _WIN32
                pthread_setname_np(pthread_self(), "Receive thread");
#endif
                std::cout << "Receive thread started: " << threadIdHex() << std::endl;

                WaitResult ready[EventWait::kMaxReadyBatch];
                // This pass's connections: the ready ones, then those whose last turn ended with whole
                // messages still buffered. The socket of such a connection may have nothing more to read,
                // so the wait would not report it again.
                std::vector<WaitResult> turns;
                std::vector<uint32_t> buffered;
                auto timersServiced = std::chrono::steady_clock::time_point{};
                // serviceTimers() found a deadline that needs it soon (see its return value).
                bool timersSoon = false;

                while (thisPtr->running)
                {
                    thisPtr->cleanUpConnections();
                    // serviceTimers() visits every connection. It ran after every wait, and with turns a peer
                    // that streams frames ends a wait every pass.
                    const auto now = std::chrono::steady_clock::now();
                    if (now - timersServiced >= std::chrono::milliseconds(kTimerServiceIntervalMs))
                    {
                        timersServiced = now;
                        timersSoon = thisPtr->serviceTimers();
                    }

                    int timeout = thisPtr->keepaliveIntervalMs.load();
                    if (timeout <= 0)
                        timeout = -1;
                    if ((timersSoon || thisPtr->drainingNow.load() != 0) &&
                        (timeout < 0 || timeout > kTimerServiceIntervalMs))
                        timeout = kTimerServiceIntervalMs;
                    if (!buffered.empty())
                        timeout = 0;
                    int n = thisPtr->waitSet.wait(ready, EventWait::kMaxReadyBatch, timeout);
                    if (!thisPtr->running)
                        break;
                    if (n < 0)
                        n = 0;
                    turns.assign(ready, ready + n);
                    for (uint32_t id : buffered)
                    {
                        bool listed = false;
                        for (int i = 0; i < n && !listed; ++i)
                            listed = ready[i].id == id;
                        if (!listed)
                        {
                            WaitResult again;
                            again.id = id;
                            turns.push_back(again);
                        }
                    }
                    buffered.clear();
                    // Paused connections the app has caught up with, or whose receive credit is back, get a turn,
                    // which resumes them; so do connections with frames left from their handshake.
                    {
                        std::lock_guard<std::mutex> guard(thisPtr->receiveMessageQueueMutex);
                        for (uint32_t id : thisPtr->toResume)
                        {
                            WaitResult again;
                            again.id = id;
                            turns.push_back(again);
                        }
                        thisPtr->toResume.clear();
                    }

                    // The end of a line's turn may give the line's next turn, which joins this pass (turns grows
                    // while it is walked).
                    for (size_t i = 0; i < turns.size(); ++i)
                    {
                        uint32_t id = turns[i].id;
                        std::mutex* io = nullptr;
                        websocketConnection* connPtr = nullptr;
                        // This is the turn its budget's line gave it; and a line waits on its budget.
                        bool lineTurn = false;
                        bool lineWaiting = false;
                        // closeConnection(c, false) came during a send that holds the connection: it reads no more.
                        bool drainAsked = false;
                        // The budget the line's next turn comes from when this turn ends: the line holds the budget,
                        // so the key stays valid while there is a line.
                        const websocketReceiveBudget* budgetKey = nullptr;
                        {
                            std::lock_guard<std::mutex> guard(thisPtr->connectionsMutex);
                            auto it = thisPtr->connections.find(id);
                            if (it == thisPtr->connections.end())
                                continue;
                            auto mit = thisPtr->connIoMutex.find(id);
                            if (!it->second.isOpen() || mit == thisPtr->connIoMutex.end() || !mit->second)
                            {
                                // Not reached while a connection is listed (a close erases it at once); it would
                                // hold its line's turn, and keep its place, for ever.
                                thisPtr->unparkLocked(it->second);
                                continue;
                            }
                            io = mit->second.get();
                            connPtr = &it->second;
                            thisPtr->takeBudgetHandOverLocked(id, *connPtr);
                            lineTurn = thisPtr->takeLineTurnLocked(*connPtr);
                            lineWaiting = thisPtr->lineWaitsLocked(*connPtr);
                            drainAsked = thisPtr->deferredDrain.find(id) != thisPtr->deferredDrain.end();
                            budgetKey = connPtr->sharedReceiveBudget().get();
                            thisPtr->recvInFlight.insert(id);
                        }

                        int ret = 0;
                        bool moreBuffered = false;
                        // The line's turn found no credit, or found the app behind on the connection or the
                        // connection closing (below).
                        bool keepPlace = false;
                        bool appBehindTurn = false;
                        {
                            std::lock_guard<std::mutex> ioGuard(*io);
                            if (turns[i].writable)
                            {
                                int flushed = connPtr->flushSend(thisPtr->useTLS);
                                bool pending = connPtr->hasPendingSend();
                                connPtr->noteWriteInterest(thisPtr->waitSet, id, pending);
                                if (flushed < 0 && flushed != socket::kWouldBlock)
                                    ret = flushed;
                            }
                            // A turn reads the socket once at most and takes kMaxMessagesPerTurn messages at
                            // most, then the next connection has its turn. A peer that streamed small frames
                            // kept this loop reading, and every other connection waited, its close included.
                            bool readSocket = turns[i].readable;
                            bool parse = readSocket || connPtr->hasBufferedInput();
                            // A paused connection has no read interest, so the wait reports it readable only for an
                            // error or a hang-up, which stay raised: the peer is gone, and the connection ends
                            // without reading what it left queued (endPausedRead). Parsing it there took one queued
                            // message a pass, outside the pause, until the socket was empty: a peer that filled its
                            // window while paused and then reset had every frame inflated past its budget. A peer
                            // that resets while paused loses the frames it left queued, an honest one too (a closed
                            // tab whose kernel answers a later write with a reset). On epoll a half-close (FIN) is
                            // not reported here, as EPOLLRDHUP is not asked for, and its frames are read after the
                            // resume. The poll backend (development hosts) reports POLLHUP whenever the system sets
                            // it; where a system sets it on a half-close (BSD and macOS can, at the read side's end
                            // of file) a paused half-closed peer ends here too, its queued frames unread. Only the
                            // connection's own turn resumes it: the one its budget's line gives it, or, when no line
                            // waits on its budget, the app's catching up (popMessageReceived). A turn for a writable
                            // socket resumed it too, past the line, whenever its peer let a write through; and a
                            // draining connection is read no more.
                            //
                            // The line's turn reads at once, when the socket has something: resumed, it would be read
                            // after the next wait, by then a connection that is not paused while the line still waits.
                            // An empty one leaves the line resumed, and its next bytes join the line's back. One the app
                            // is behind on leaves the line (the timer pass puts it back), and one that finds no credit,
                            // which nothing else of its budget can have spent while the line waits, keeps its place.
                            if (connPtr->isReadPaused())
                            {
                                parse = false;
                                if (readSocket)
                                    ret = connPtr->endPausedRead();
                                else if (lineTurn)
                                {
                                    // A connection that is closing reads no more: it leaves the line like one the
                                    // app is behind on, with no next turn from it (review gateway-5b, L2).
                                    if (drainAsked || connPtr->isDraining() || thisPtr->appIsBehind(id))
                                        appBehindTurn = true;
                                    else if (!connPtr->receiveCreditLeft(std::chrono::steady_clock::now()))
                                        keepPlace = true;
                                    else
                                    {
                                        connPtr->resumeReading(thisPtr->waitSet, id);
                                        readSocket = connPtr->inputWaiting(thisPtr->useTLS);
                                        parse = readSocket || connPtr->hasBufferedInput();
                                    }
                                }
                                else if (!turns[i].writable && !lineWaiting && !connPtr->isDraining() && !drainAsked &&
                                         !thisPtr->appIsBehind(id) &&
                                         connPtr->receiveCreditLeft(std::chrono::steady_clock::now()))
                                {
                                    connPtr->resumeReading(thisPtr->waitSet, id);
                                    parse = connPtr->hasBufferedInput();
                                }
                            }
                            // The same checks before any read of a connection that is not paused: a budget another
                            // connection used up (one shared with it) leaves this one unread too, or each socket
                            // of a user took one more message past the budget; and the app may be behind on
                            // messages the handshake thread handed over. While a line waits on its budget it reads
                            // only when the line gives it a turn: it joins the line's back. Reading whenever the
                            // credit was back let a peer that timed its bytes keep the credit spent at every pass,
                            // and the line never had a turn (review gateway-5, L1).
                            else if (parse && (lineWaiting || thisPtr->appIsBehind(id) ||
                                               !connPtr->receiveCreditLeft(std::chrono::steady_clock::now())))
                            {
                                connPtr->pauseReading(thisPtr->waitSet, id);
                                parse = false;
                            }
                            uint32_t taken = 0;
                            std::unique_ptr<websocketMessage> m;
                            while (ret == 0 && parse)
                            {
                                if (taken == kMaxMessagesPerTurn)
                                {
                                    moreBuffered = true;
                                    break;
                                }
                                if (!m)
                                    m.reset(new websocketMessage());
                                ret = connPtr->pump(*m, thisPtr->useTLS, readSocket);
                                readSocket = false;
                                if (ret <= 0)
                                    break;
                                // A message that uses up the receive credit pauses the connection like one the app
                                // is behind on; serviceTimers() gives it a turn once the credit is back.
                                const bool spent = connPtr->spendMessageCredit(*m);
                                const bool behind = thisPtr->pushMessageReceived(std::make_pair(id, std::move(m)));
                                ret = 0;
                                taken += 1;
                                parse = connPtr->hasBufferedInput();
                                if (behind || spent)
                                {
                                    connPtr->pauseReading(thisPtr->waitSet, id);
                                    break;
                                }
                                // The app asked to close it during this turn: the close ends the turn.
                                std::lock_guard<std::mutex> guard(thisPtr->connectionsMutex);
                                if (thisPtr->deferredClose.find(id) != thisPtr->deferredClose.end() ||
                                    thisPtr->deferredDrain.find(id) != thisPtr->deferredDrain.end())
                                    break;
                            }
                            // A Pong or a Close that pump() could not send in full waits for the socket.
                            if (connPtr->isOpen() && connPtr->hasPendingSend())
                                connPtr->noteWriteInterest(thisPtr->waitSet, id, true);
                            // A connection paused for its credit, or left with a message unfinished, needs
                            // serviceTimers() soon: the next wait could otherwise block until an event that a
                            // paused or silent peer never sends.
                            if (connPtr->isReadPaused() || connPtr->isMessageUnfinished())
                                timersSoon = true;
                        }

                        {
                            std::lock_guard<std::mutex> guard(thisPtr->connectionsMutex);
                            thisPtr->recvInFlight.erase(id);
                            // A connection the turn left paused waits in its budget's line; one it resumed, or that
                            // is ending, leaves it. The line's turn gives up its place, unless it found no credit,
                            // and a connection it left paused (its read spent the credit) joins the back; one the app
                            // is behind on leaves the line. The connection is still there: a close waits while it is
                            // in flight.
                            const bool stays = connPtr->isReadPaused() && (ret == 0 || ret == socket::kWouldBlock);
                            if (!keepPlace)
                            {
                                if (lineTurn)
                                    thisPtr->unparkLocked(*connPtr);
                                if (stays && !appBehindTurn)
                                    thisPtr->parkLocked(id, *connPtr);
                                else
                                    thisPtr->unparkLocked(*connPtr);
                            }
                            if (thisPtr->deferredDrain.find(id) != thisPtr->deferredDrain.end())
                                moreBuffered = false;
                            thisPtr->applyDeferredDrainLocked(id);
                            auto dit = thisPtr->deferredClose.find(id);
                            if (dit != thisPtr->deferredClose.end())
                            {
                                moreBuffered = false;
                                if (thisPtr->sendInFlight.find(id) == thisPtr->sendInFlight.end())
                                {
                                    bool clean = dit->second;
                                    thisPtr->finishCloseLocked(id, clean);
                                }
                            }
                            // A draining connection this turn flushed may end now.
                            thisPtr->endDrainedLocked(id);
                            // The line's turn was charged by now: the line has its next turn while credit lasts. Not
                            // after a turn that found no credit, or the app behind: the next pass gives that one, so a
                            // line of connections the app is behind on costs a turn a pass, not one each.
                            uint32_t next = 0;
                            if (lineTurn && !keepPlace && !appBehindTurn && thisPtr->nextLineTurnLocked(budgetKey, next))
                            {
                                WaitResult again;
                                again.id = next;
                                turns.push_back(again);
                            }
                        }
                        if (moreBuffered && ret == 0)
                            buffered.push_back(id);

                        if (ret == socket::kWouldBlock || ret == 0)
                            continue;

                        if (ret < 0)
                        {
                            if (ret == -3)
                                std::cerr << "receiveWebsocketMessage connection closed by other side" << std::endl;
                            else if (ret == -2)
                                std::cerr << "receiveWebsocketMessage connection closed by us" << std::endl;
                            else if (ret != kCloseQuiet)
                                std::cerr << "receive error " << ret << ", closing the connection" << std::endl;

                            // Any other negative code is a socket or TLS failure, such as a peer that
                            // dropped without a TLS close (SSL_read reports an unexpected EOF as -1).
                            // That connection is gone like one closed by the other side. Leaving it
                            // open kept it readable, and this loop spun on it until it expired.
                            // kCloseQuiet is a close this side started, which the app already knows.
                            if (ret != kCloseQuiet)
                            {
                                std::unique_ptr<websocketMessage> closed(new websocketMessage());
                                closed->buf.clear();
                                closed->type = FRAME_CLOSE;
                                thisPtr->pushMessageReceived(std::make_pair(id, std::move(closed)));
                            }

                            thisPtr->connectionsToBeClosedMutex.lock();
                            thisPtr->connectionsToBeClosed.push(std::make_pair(id, ret == -2));
                            thisPtr->connectionsToBeClosedMutex.unlock();
                        }
                    }
                }
            });


        std::thread sendThread([&]()
            {
#ifndef _WIN32
                pthread_setname_np(pthread_self(), "Send thread");
#endif
                std::cout << "Send thread started: " << threadIdHex() << std::endl;

                while (thisPtr->running)
                {
                    std::pair<uint32_t, std::unique_ptr<websocketMessage> > m;
                    {
                        std::unique_lock<std::mutex> lock(thisPtr->sendMessageQueueMutex);
                        thisPtr->sendCv.wait(lock, [thisPtr]()
                        {
                            return !thisPtr->sendMessageQueue.empty() || !thisPtr->running;
                        });
                        if (!thisPtr->running && thisPtr->sendMessageQueue.empty())
                            break;
                        if (thisPtr->sendMessageQueue.empty())
                            continue;
                        m = std::move(thisPtr->sendMessageQueue.front());
                        thisPtr->sendMessageQueue.pop();
                    }

                    // An empty message is the close closeConnection(c, false) queued behind what the app had queued
                    // for c, all of which this thread has written or left in pendingOut by now.
                    if (!m.second)
                    {
                        std::lock_guard<std::mutex> guard(thisPtr->connectionsMutex);
                        thisPtr->closeAfterSendsLocked(m.first);
                        continue;
                    }

                    if (m.second)
                    {
                        thisPtr->cleanUpConnections();

                        std::mutex* io = nullptr;
                        websocketConnection* connPtr = nullptr;
                        {
                            std::lock_guard<std::mutex> guard(thisPtr->connectionsMutex);
                            auto it = thisPtr->connections.find(m.first);
                            // What the app queued after closeConnection(c, false) is not sent.
                            if (it != thisPtr->connections.end() && !it->second.sendsEnded())
                            {
                                auto mit = thisPtr->connIoMutex.find(m.first);
                                if (mit != thisPtr->connIoMutex.end() && mit->second)
                                {
                                    io = mit->second.get();
                                    connPtr = &it->second;
                                    thisPtr->sendInFlight.insert(m.first);
                                }
                            }
                        }

                        if (!connPtr || !io)
                        {
                            thisPtr->trafficCounters.sendsDropped.fetch_add(1, std::memory_order_relaxed);
                            continue;
                        }

                        int ret = 0;
                        {
                            std::lock_guard<std::mutex> ioGuard(*io);
                            ret = connPtr->sendWebsocketMessage(*m.second, thisPtr->useTLS);
                            if (connPtr->isOpen())
                                connPtr->noteWriteInterest(thisPtr->waitSet, m.first, connPtr->hasPendingSend());
                        }

                        {
                            std::lock_guard<std::mutex> guard(thisPtr->connectionsMutex);
                            thisPtr->sendInFlight.erase(m.first);
                            thisPtr->applyDeferredDrainLocked(m.first);
                            auto dit = thisPtr->deferredClose.find(m.first);
                            if (dit != thisPtr->deferredClose.end() &&
                                thisPtr->recvInFlight.find(m.first) == thisPtr->recvInFlight.end())
                            {
                                bool clean = dit->second;
                                thisPtr->finishCloseLocked(m.first, clean);
                            }
                            thisPtr->endDrainedLocked(m.first);
                        }

                        if (ret == socket::kWouldBlock)
                            continue;

                        //error happened
                        if (ret < 0)
                        {
                            //other side closed the connection
                            if (ret == -3)
                            {
                                std::cerr << "sendWebsocketMessage connection closed by other side" << std::endl;
                            }
                            else if(ret == -2)
                            {
                                std::cerr << "sendWebsocketMessage connection closed by us" << std::endl;
                            }
                            else
                            {
                                std::cerr << "send error " << ret << std::endl;
                            }

                            if(ret == -3 || ret == -2)
                            {
                                m.second->buf.clear();
                                m.second->type = FRAME_CLOSE;
                                thisPtr->pushMessageReceived(std::move(m));

                                thisPtr->connectionsToBeClosedMutex.lock();
                                thisPtr->connectionsToBeClosed.push(std::make_pair(m.first, ret == -2));
                                thisPtr->connectionsToBeClosedMutex.unlock();
                            }

                            continue;
                        }
                    }
                }
            });

        sendThread.join();
        receiveThread.join();
    }

    std::pair<uint32_t, std::unique_ptr<websocketMessage> > popMessageToSend()
    {
        std::lock_guard<std::mutex> guard(sendMessageQueueMutex);
        if (sendMessageQueue.empty())
        {
            return {};
        }
        auto m = std::move(sendMessageQueue.front());
        sendMessageQueue.pop();
        return m;
    }

    // True when the message's connection now has more waiting for the app than the limits allow (it is then
    // marked paused, and popMessageReceived resumes it).
    bool pushMessageReceived(std::pair<uint32_t, std::unique_ptr<websocketMessage> >  m)
    {
        std::lock_guard<std::mutex> guard(receiveMessageQueueMutex);
        Undelivered& u = undelivered[m.first];
        u.messages += 1;
        u.bytes += m.second ? m.second->buf.size() : 0;
        if ((maxUndeliveredMessages != 0 && u.messages >= maxUndeliveredMessages) ||
            (maxUndeliveredBytes != 0 && u.bytes >= maxUndeliveredBytes))
            u.paused = true;
        const bool behind = u.paused;
        receiveMessageQueue.push(std::move(m));
        if (messageReceivedHook)
            messageReceivedHook(messageReceivedHookData);
        return behind;
    }

    // True while the connection waits for the app to take half of its undelivered messages.
    bool appIsBehind(uint32_t c)
    {
        std::lock_guard<std::mutex> guard(receiveMessageQueueMutex);
        auto it = undelivered.find(c);
        return it != undelivered.end() && it->second.paused;
    }

    // Keepalives, close timeouts, message arrival and receive credit. True while a connection waits for its
    // credit or has an unfinished message: the receive thread then comes back within kTimerServiceIntervalMs.
    bool serviceTimers()
    {
        auto now = std::chrono::steady_clock::now();
        int interval = keepaliveIntervalMs.load();
        bool soon = false;
        std::vector<uint32_t> creditBack;
        std::vector<uint32_t> ids;
        {
            std::lock_guard<std::mutex> guard(connectionsMutex);
            std::vector<uint32_t> drainsEnding;
            std::vector<uint32_t> drainsDone;
            for (auto& c : connections)
            {
                // A draining connection needs only its end from a pass: past its deadline, or with nothing sent since
                // the pass before, or too much unsent, it ends at once; with all of it out, it ends cleanly. Checked
                // here, without its I/O mutex (no turn or send holds it) and without touching the wait set: its write
                // interest follows its sends. It got a whole visit, with an epoll_ctl, each pass (review gateway-5b,
                // M1).
                if (c.second.isDraining())
                {
                    if (recvInFlight.find(c.first) != recvInFlight.end() ||
                        sendInFlight.find(c.first) != sendInFlight.end())
                        continue;
                    if (c.second.closeTimedOut(now) || c.second.drainStalled())
                        drainsEnding.push_back(c.first);
                    else if (c.second.drained())
                        drainsDone.push_back(c.first);
                    continue;
                }
                // A connection in its budget's line needs nothing else from a pass while it waits there: a paused
                // connection gets no Ping and no arrival check, and its line gives it its turn. A budget the owner
                // handed it is taken over here, as at its next turn; one this side is closing is visited for its
                // close deadline. The rest of the pass is not spent on it.
                if (c.second.parkedTicket() != 0 && !c.second.isClosing())
                {
                    if (!budgetHandOver.empty())
                        takeBudgetHandOverLocked(c.first, c.second);
                    continue;
                }
                ids.push_back(c.first);
            }
            for (uint32_t id : drainsEnding)
                finishCloseLocked(id, false);
            for (uint32_t id : drainsDone)
                finishCloseLocked(id, true);
        }

        for (size_t i = 0; i < ids.size(); ++i)
        {
            uint32_t id = ids[i];
            std::mutex* io = nullptr;
            websocketConnection* connPtr = nullptr;
            {
                std::lock_guard<std::mutex> guard(connectionsMutex);
                auto it = connections.find(id);
                if (it == connections.end() || !it->second.isOpen())
                    continue;
                // The send thread may hold the connection; it never touches the budget.
                takeBudgetHandOverLocked(id, it->second);
                if (recvInFlight.find(id) != recvInFlight.end() || sendInFlight.find(id) != sendInFlight.end())
                    continue;
                auto mit = connIoMutex.find(id);
                if (mit == connIoMutex.end() || !mit->second)
                    continue;
                io = mit->second.get();
                connPtr = &it->second;
                recvInFlight.insert(id);
            }

            int ret = 0;
            bool timedOut = false;
            bool park = false;
            {
                std::lock_guard<std::mutex> ioGuard(*io);
                timedOut = connPtr->closeTimedOut(now);
                if (!timedOut)
                    ret = connPtr->serviceArrival(useTLS, now);
                if (!timedOut && ret == 0)
                    ret = connPtr->serviceKeepalive(useTLS, now, interval);
                if (connPtr->isOpen() && connPtr->hasPendingSend())
                    connPtr->noteWriteInterest(waitSet, id, true);
                // A paused connection with a budget joins its line (below), which gives it its turn; one without
                // waits for the app alone. A draining one waits for neither.
                if (ret == 0 && !timedOut && connPtr->isReadPaused() && !connPtr->isDraining())
                {
                    if (!connPtr->sharedReceiveBudget())
                        creditBack.push_back(id);
                    else
                        park = true;
                }
                if (connPtr->isMessageUnfinished())
                    soon = true;
            }

            {
                std::lock_guard<std::mutex> guard(connectionsMutex);
                recvInFlight.erase(id);
                if (park && !timedOut)
                    parkLocked(id, *connPtr);
                applyDeferredDrainLocked(id);
                // The send thread may have taken the connection since its in-flight check above. A timed-out
                // close then waits like a close asked for meanwhile, and the send thread finishes it: closing
                // it here freed the connection under that thread. A draining connection whose peer has not read
                // what was queued for it by its deadline ends so.
                if (timedOut)
                    deferredClose[id] = false;
                auto dit = deferredClose.find(id);
                if (dit != deferredClose.end())
                {
                    if (sendInFlight.find(id) == sendInFlight.end())
                    {
                        bool clean = dit->second;
                        finishCloseLocked(id, clean);
                    }
                    continue;
                }
                endDrainedLocked(id);
            }

            if (ret == -2 || ret == -3)
            {
                std::unique_ptr<websocketMessage> closed(new websocketMessage());
                closed->type = FRAME_CLOSE;
                pushMessageReceived(std::make_pair(id, std::move(closed)));
                connectionsToBeClosedMutex.lock();
                connectionsToBeClosed.push(std::make_pair(id, ret == -2));
                connectionsToBeClosedMutex.unlock();
            }
        }

        // One turn for the first of each line whose budget has credit and that has no turn out.
        std::vector<uint32_t> lineTurns;
        {
            std::lock_guard<std::mutex> guard(connectionsMutex);
            takeTurnsFromLinesLocked(now, lineTurns);
            if (!parkedByBudget.empty())
                soon = true;
        }

        // A paused connection without a budget gets a turn, which resumes it unless the app is still behind on it;
        // popMessageReceived() gives it one when the app catches up. A line's turn always goes: the turn itself sees
        // whether the app is behind, and lets the line go on.
        bool resumed = false;
        if (!creditBack.empty() || !lineTurns.empty())
        {
            std::lock_guard<std::mutex> guard(receiveMessageQueueMutex);
            for (uint32_t id : creditBack)
            {
                auto it = undelivered.find(id);
                if (it == undelivered.end() || !it->second.paused)
                {
                    toResume.push_back(id);
                    resumed = true;
                }
            }
            for (uint32_t id : lineTurns)
            {
                toResume.push_back(id);
                resumed = true;
            }
        }
        // The receive thread takes the turns after its next wait, which this ends at once.
        if (resumed)
            waitSet.wakeup();
        return soon;
    }

    void cleanUpConnections()
    {
        std::lock_guard<std::mutex> guard(connectionsToBeClosedMutex);

        while (!this->connectionsToBeClosed.empty())
        {
            auto candidate = this->connectionsToBeClosed.front();
            this->connectionsToBeClosed.pop();
            // These ended (the peer, an error, a failed send): they close at once, without draining.
            this->closeConnectionNow(candidate.first, candidate.second);
        }
    }

public:
    // close() wakes a listening thread that waits for a connection or between bind() retries, and closes the
    // listening socket only after that thread has joined. Code that depends on that can test for this name.
    static constexpr bool kCloseWakesListener = true;
    // The receive thread serves connections in turns of at most kMaxMessagesPerTurn messages and one read, and
    // a close asked for during a turn ends it. Code that depends on that can test for this name.
    static constexpr bool kReceiveTakesTurns = true;
    // setMaxMessageBytesByType() exists. Code that uses it can test for this name.
    static constexpr bool kMessageCapsByType = true;
    // setMaxUndelivered() exists, and a connection the app is behind on is left out of turns. Code that depends
    // on that can test for this name.
    static constexpr bool kLimitsUndelivered = true;
    // setReceiveBudget(), setMessageArrival(), setHandshakeFirstByteMs() and websocketConnection::heldBufferBytes()
    // exist; the first three are off until set. Whatever the owner sets, a connection gives back a buffer emptied
    // above kKeepBufferBytes, received bytes count as keepalive activity, a paused connection gets no Ping and its
    // resume counts as activity, and frames that came with the handshake take turns. Code that depends on that can
    // test for this name.
    static constexpr bool kBoundsPerConnection = true;
    // websocketReceiveBudget (receiveBudget here), setConnectionReceiveBudget() and setHandshakeTimeoutMs() exist;
    // setReceiveBudget() takes a rate of 0 as an allowance; a refused message's inflating is paid from its
    // connection's budget, and a connection whose budget another one used up, or that the app is behind on, is left
    // unread before its next read; a paused connection the wait reports for a hang-up or an error is ended without
    // reading what its peer left queued; a failed handshake writes no Close frame. Code that depends on that can
    // test for this name.
    static constexpr bool kSharesReceiveBudget = true;
    using receiveBudget = websocketReceiveBudget;
    // setConnectionReceiveBudget() takes a message cap that the receive thread sets with the budget, and a
    // continuation whose declared length takes its message past the cap ends the connection at its header. Code that
    // depends on that can test for this name.
    static constexpr bool kCapTravelsWithBudget = true;
    // A compressed message is charged the larger of its bytes on the wire and its bytes inflated, and one whose input
    // passes twice its output plus 64 KB ends the connection with 1009. Code that depends on that can test for this
    // name.
    static constexpr bool kChargesWireBytes = true;
    // Every byte read after the handshake is charged to the receive budget as it is read, frame headers included and
    // wherever its message ends, and each frame parsed a little more; a compressed message pays the larger of its
    // input plus a charge per deflate block (by kind) and its output; one whose input passes twice its output plus
    // 64 KB (or a sixteenth of the connection's cap, if less) or whose charge passes its cap and an eighth ends the
    // connection with 1009; websocketReceiveBudget::spent() exists. Code that depends on that can test for this name.
    static constexpr bool kChargesWhatItReads = true;
    // Each read is charged the bytes the socket gave it (with TLS, whole records, the empty ones too) and at least
    // websocketConnection::kReadChargeBytes, each data message kMessageChargeBytes more, and a compressed message's
    // block charges on top of the larger of its input and output; the handshake searches only what each read added.
    // Code that depends on that can test for this name.
    static constexpr bool kChargesEachRead = true;
    // The upgrade request is refused past kMaxHandshakeRecords TLS records as well as past kMaxHandshakeReads reads, a
    // read's charge starts again from nothing when its session's counts go back, and setMinimumTlsVersion() exists.
    // Code that depends on that can test for this name.
    static constexpr bool kCountsHandshakeRecords = true;
    // The paused connections of a budget wait in a line in the order they paused, and when its credit comes back the
    // first of the line get turns, as far as the credit pays (kLineTurnsOneAtATime says how); the rest are not
    // touched, and a timer pass spends next to nothing on them. Only that turn, or the app catching up, resumes a
    // paused connection. Code that depends on that can test for this name.
    static constexpr bool kResumesByCredit = true;
    // A budget's line gives one turn at a time, to its first connection, and the next once that turn has been charged,
    // while the credit lasts; a connection whose turn finds no credit keeps its place, and while a line waits no other
    // connection of its budget reads: one with bytes joins the line's back. lineTurnsGiven counts the turns lines gave.
    // Code that depends on that can test for this name.
    static constexpr bool kLineTurnsOneAtATime = true;
    // closeConnection(c, false) takes the connection off its budget and its line and stops reading it at once, then
    // writes what the app queued for it before the close, a Close frame, the TLS close_notify and a FIN, within
    // kCloseHandshakeTimeoutMs; a clean close drops up to 64 KB the peer sent unread before it closes the socket, so
    // that it ends with a FIN rather than a reset. Code that depends on that can test for this name.
    static constexpr bool kCloseSendsQueued = true;
    // A drain is bounded whatever the peer does: one owner (the budget it gave the connection, or else the peer's host)
    // has kMaxDrainsPerOwner drains in flight at most; a drain holds kMaxDrainUnsentBytes unsent at most, and one
    // that sent nothing over a timer pass ends at the next; past any of them the connection ends at once. A draining
    // connection holds no read buffers, takes no budget and no line turn, and costs a timer pass a few lookups. Code
    // that depends on that can test for this name.
    static constexpr bool kDrainsBounded = true;
    // setAllowedOrigins() exists, and the handshake refuses an Origin it does not list before the 101. Code that
    // depends on that can test for this name.
    static constexpr bool kChecksOrigin = true;
    // traffic() exists: bytes in and out, deflate and inflate, the send queue's depth and drops, and the handshakes
    // and their time. Code that depends on that can test for this name.
    static constexpr bool kCountsTraffic = true;
    static constexpr uint32_t kMaxDrainsPerOwner = 4;
    // Every turn a budget's line has given, in this process. For tests.
    static inline std::atomic<uint64_t> lineTurnsGiven{0};

    websocketServer(bool secure = false, bool allowDeflate = true)
    {
        useTLS = secure;
        permitDeflate = allowDeflate;
    }

	void run(const std::string& address, int port, bool (*acceptConnectionCallbackPtr)(uint32_t, const std::string&, void*) = nullptr, void* callbackDataPtr = nullptr)
	{
        acceptConnectionCallback = acceptConnectionCallbackPtr;
        acceptConnectionCallbackDataPtr = callbackDataPtr;

        if (!waitSet.init() || !listenWait.init())
        {
            std::cerr << "EventWait init failed" << std::endl;
            return;
        }

        for (int i = 0; i < kHandshakeThreadCount; ++i)
            handshakeThreads[i] = std::thread(handshakeWorker, this);

		listeningThread = std::thread(listenToConnections, this, address, port);
        messagingThread = std::thread(handleMessaging, this);
	}

	void close()
	{
        running = false;

        waitSet.wakeup();
        sendCv.notify_all();
        handshakeCv.notify_all();
        if (listenWait.isOpen())
            listenWait.wakeup();

        std::cout << "Joining listening thread" << std::endl;

        if (listeningThread.joinable())
        {
            listeningThread.join();
        }
        // The listening thread has ended, so nothing else uses the socket now.
        listenWait.close();
        listeningSocket.close(false);

        std::cout << "Joining messaging thread" << std::endl;

        if (messagingThread.joinable())
        {
            messagingThread.join();
        }

        for (int i = 0; i < kHandshakeThreadCount; ++i)
        {
            if (handshakeThreads[i].joinable())
                handshakeThreads[i].join();
        }

        // Sockets still waiting for a handshake thread.
        {
            std::lock_guard<std::mutex> guard(handshakeMutex);
            handshakeHosts.clear();
            readyHosts.clear();
            handshakesPending = 0;
        }

        std::cout << "Closing all remaining connections" << std::endl;

        {
            std::lock_guard<std::mutex> guard(connectionsMutex);
            for (auto& c : connections)
            {
                waitSet.remove(c.first);
                c.second.close(useTLS);
            }
            connections.clear();
            peerByConn.clear();
            connIoMutex.clear();
            recvInFlight.clear();
            sendInFlight.clear();
            budgetHandOver.clear();
            parkedByBudget.clear();
            deferredDrain.clear();
            drainsByBudget.clear();
            drainsByHost.clear();
            drainOwnerOf.clear();
            drainingNow = 0;
        }

        waitSet.close();

        std::cout << "Clearing all remaining messages" << std::endl;

        {
            std::lock_guard<std::mutex> guard2(sendMessageQueueMutex);
            while (!sendMessageQueue.empty())
            {
                sendMessageQueue.pop();
            }
        }

        std::lock_guard<std::mutex> guard3(receiveMessageQueueMutex);
        while (!receiveMessageQueue.empty())
        {
            receiveMessageQueue.pop();
        }
        undelivered.clear();
        toResume.clear();
	}

    // Ends a connection. clean: a Close frame now, and the socket kept, still read, until the peer's Close or the
    // close timeout (kCloseHandshakeTimeoutMs). Otherwise the connection ends without waiting for the peer: at once it
    // is read no more, the app gets nothing more from it, and it leaves its receive budget and its budget's line (a
    // turn or a send that holds it ends first). What the app queued for it before this call is still written, in
    // order, then a Close frame (kCloseNormal), the TLS close_notify and a FIN end the stream, as soon as all of it is
    // out: the send thread reaches the close behind the frames queued before it. The drain is bounded whatever the
    // peer does (beginDrainLocked): its owner has kMaxDrainsPerOwner in flight at most, it holds kMaxDrainUnsentBytes
    // unsent at most, one that sent nothing over a timer pass ends at the next, and none outlasts
    // kCloseHandshakeTimeoutMs and a pass; past any of these it is closed at once, as it is, what it held unsent lost
    // (a displaced tab with a large reply in flight then misses what was queued behind it). Meanwhile the connection
    // counts against maxConnections, as a connected one. Before, it was closed at once, and the frames the send thread
    // had not written yet, and whatever waited in pendingOut, were lost (review gateway-5, L2); a socket closed with
    // bytes it never read ended with a reset as well; and then a drain had no bound but its deadline, so a peer that
    // did not read held one per close for 5 s, counted by no cap of the owner's (review gateway-5b, M1).
    void closeConnection(uint32_t c, bool clean = true)
    {
        if (clean)
        {
            closeConnectionNow(c, true);
            return;
        }
        std::cout << "WebsocketServer close" << std::endl;
        {
            std::lock_guard<std::mutex> guard(connectionsMutex);
            auto it = connections.find(c);
            if (it == connections.end() || it->second.isDraining() || deferredDrain.find(c) != deferredDrain.end() ||
                deferredClose.find(c) != deferredClose.end())
                return;
            const bool inFlight =
                recvInFlight.find(c) != recvInFlight.end() || sendInFlight.find(c) != sendInFlight.end();
            // Past its owner's kMaxDrainsPerOwner the connection ends at once (at the end of the turn or the send that
            // holds it), as at 5f6f68a.
            drainOwner owner = drainOwnerLocked(c, it->second);
            if (!claimDrainLocked(owner))
            {
                if (inFlight)
                    deferredClose[c] = false;
                else
                    finishCloseLocked(c, false);
                return;
            }
            drainOwnerOf[c] = std::move(owner);
            if (inFlight)
                deferredDrain.insert(c);
            else
                beginDrainLocked(c, it->second);
        }
        {
            std::lock_guard<std::mutex> guard(sendMessageQueueMutex);
            sendMessageQueue.push(std::make_pair(c, std::unique_ptr<websocketMessage>()));
            sendCv.notify_one();
        }
        // A wait with no deadline takes up the drain's at once.
        if (waitSet.isOpen())
            waitSet.wakeup();
    }

    std::string getConnectionURL(uint32_t c)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        auto it = connections.find(c);
        if (it != connections.end())
        {
            return it->second.getURL();
        }
        return "";
    }

    // Address from accept(), including the family prefix and port.
    // Empty when this id was not accepted on this server.
    std::string peerAddress(uint32_t c)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        auto it = peerByConn.find(c);
        if (it == peerByConn.end())
            return "";
        return it->second;
    }

	bool hasConnections()
	{
        std::lock_guard<std::mutex> guard(connectionsMutex);
		return !connections.empty();
	}

    uint32_t connectionCount()
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        return uint32_t(connections.size());
    }

    // The oldest TLS version this process's TLS servers accept (TLSsession::setMinimumVersion): one TLS context serves
    // every websocketServer in the process, so this sets it for all of them. TLS1_2_VERSION until set. Call it before
    // run(). False when OpenSSL refuses the version.
    static bool setMinimumTlsVersion(int version)
    {
        return TLSsession::setMinimumVersion(version);
    }

    void setMaxConnections(uint32_t n)
    {
        maxConnections = n;
    }

    // Sockets one host may have waiting for a handshake thread, besides the kMaxRunningHandshakesPerHost
    // running (see handshakeHostKey for what a host is). One host behind a large NAT may need more.
    void setMaxWaitingHandshakesPerHost(size_t n)
    {
        std::lock_guard<std::mutex> guard(handshakeMutex);
        maxWaitingHandshakesPerHost = n;
    }

    void setPermitDeflate(bool allow)
    {
        permitDeflate = allow;
    }

    void setMaxFramePayload(uint32_t n)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        if (n == 0)
            return;
        maxFramePayload = n;
        for (auto &c : connections)
            c.second.setLimits(n, maxMessageBytes);
    }

    // Startup setting. It also resets every open connection to n, including one
    // raised or lowered with setConnectionMaxMessageBytes.
    void setMaxMessageBytes(uint32_t n)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        if (n == 0)
            return;
        maxMessageBytes = n;
        for (auto &c : connections)
            c.second.setLimits(maxFramePayload, n);
    }

    // Caps on one text and on one binary message, after inflation, for new and open connections; 0 leaves only
    // the message cap. A message over its cap ends the connection with 1009, and inflating stops once the cap
    // is passed: an owner that checked the size itself saw it only after the whole message cap was inflated.
    void setMaxMessageBytesByType(uint32_t textBytes, uint32_t binaryBytes)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        maxTextMessageBytes = textBytes;
        maxBinaryMessageBytes = binaryBytes;
        for (auto &c : connections)
            c.second.setTypeLimits(textBytes, binaryBytes);
    }

    // Startup setting: the message cap new connections start with (see initialMaxMessageBytes).
    void setInitialMaxMessageBytes(uint32_t n)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        initialMaxMessageBytes = n;
    }

    // Sets one open connection's message cap at once; 0 means maxMessageBytes. False when the connection is gone. A
    // receive in flight sees the new cap on its next check, so a message it is reading can be inflated to a raised
    // cap and charged to the budget the connection had: to raise the cap as the connection moves to a new budget,
    // pass the cap to setConnectionReceiveBudget.
    bool setConnectionMaxMessageBytes(uint32_t c, uint32_t n)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        auto it = connections.find(c);
        if (it == connections.end())
            return false;
        it->second.setLimits(0, n != 0 ? n : maxMessageBytes);
        return true;
    }

    void setKeepaliveIntervalMs(int ms)
    {
        keepaliveIntervalMs.store(ms);
    }

    void setSubprotocols(std::vector<std::string> protocols)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        subprotocols = std::move(protocols);
    }

    // The Origin values an upgrade may carry, compared exactly; one without a match gets a 400 before the 101.
    // Empty (the default) accepts any Origin.
    void setAllowedOrigins(std::vector<std::string> origins)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        allowedOrigins = std::move(origins);
    }

    void setMessageReceivedHook(void (*fn)(void*), void* data)
    {
        messageReceivedHook = fn;
        messageReceivedHookData = data;
    }

    EventWaitBackend waitBackend() const
    {
        return waitSet.backend();
    }

    bool hasMessagesReceived()
    {
        std::lock_guard<std::mutex> guard(receiveMessageQueueMutex);
        return !receiveMessageQueue.empty();
    }

	void broadcastMessage(std::unique_ptr<websocketMessage> m)
	{
        std::lock_guard<std::mutex> guard(connectionsMutex);
		for (auto& c : connections)
		{
            //make a copy for each connection
			pushMessageToSend(std::make_pair(c.first, std::unique_ptr<websocketMessage>(new websocketMessage(*m))));
		}
	}

    void pushMessageToSend(std::pair<uint32_t, std::unique_ptr<websocketMessage> > m)
    {
        // An empty message in the queue is a close (closeConnection); the send thread skipped the app's.
        if (!m.second)
            return;
        std::lock_guard<std::mutex> guard(sendMessageQueueMutex);
        sendMessageQueue.push(std::move(m));
        const uint64_t depth = sendMessageQueue.size();
        trafficCounters.queueDepthSum.fetch_add(depth, std::memory_order_relaxed);
        trafficCounters.queueDepth[websocketTraffic::queueDepthBucket(depth)].fetch_add(1, std::memory_order_relaxed);
        sendCv.notify_one();
    }

    // This server's traffic counters, read with relaxed loads.
    const websocketTraffic& traffic() const
    {
        return trafficCounters;
    }

    std::pair<uint32_t, std::unique_ptr<websocketMessage> > popMessageReceived()
    {
        std::pair<uint32_t, std::unique_ptr<websocketMessage> > m;
        bool resume = false;
        {
            std::lock_guard<std::mutex> guard(receiveMessageQueueMutex);
            if (receiveMessageQueue.empty())
                return m;
            m = std::move(receiveMessageQueue.front());
            receiveMessageQueue.pop();
            auto it = undelivered.find(m.first);
            if (it != undelivered.end())
            {
                Undelivered& u = it->second;
                u.messages -= u.messages > 0 ? 1 : 0;
                const size_t size = m.second ? m.second->buf.size() : 0;
                u.bytes -= size < u.bytes ? size : u.bytes;
                if (u.paused && (maxUndeliveredMessages == 0 || u.messages <= maxUndeliveredMessages / 2) &&
                    (maxUndeliveredBytes == 0 || u.bytes <= maxUndeliveredBytes / 2))
                {
                    u.paused = false;
                    toResume.push_back(m.first);
                    resume = true;
                }
                if (u.messages == 0 && !u.paused)
                    undelivered.erase(it);
            }
        }
        if (resume && waitSet.isOpen())
            waitSet.wakeup();
        return m;
    }

    // A connection whose messages wait for the app past either limit is left out of turns, its socket unread,
    // until the app has taken half of them; 0 turns a limit off. Defaults: 3000 messages, 32 MB.
    void setMaxUndelivered(size_t messages, size_t bytes)
    {
        std::lock_guard<std::mutex> guard(receiveMessageQueueMutex);
        maxUndeliveredMessages = messages;
        maxUndeliveredBytes = bytes;
    }

    // Startup setting: message bytes, after inflation, each new connection may take at once (burst) and then each
    // second (perSecond), from a budget of its own (websocketReceiveBudget). A connection past it is left out of
    // turns, its socket unread, until its credit is back, so a stream of small frames that each inflate to the
    // message cap costs the receive thread at most the budget. A rate of 0 makes it an allowance that does not
    // refill: an owner that authenticates connections starts each with a small one and gives it a budget with
    // setConnectionReceiveBudget once it knows the user. A burst of 0 turns it off (the default).
    void setReceiveBudget(uint64_t burst, uint64_t perSecond)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        receiveBurstBytes = burst;
        receiveBytesPerSec = perSecond;
    }

    // Moves one open connection onto a budget, which other connections may share: all of one user's sockets on
    // one budget take no more than it, however many the user opens. Null takes the connection off any budget.
    // False when the connection is gone, or closeConnection(c, false) ended it. The receive thread takes the budget
    // over before the connection's next turn, or within kTimerServiceIntervalMs while it is paused.
    bool setConnectionReceiveBudget(uint32_t c, std::shared_ptr<websocketReceiveBudget> budget)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        if (!budgetCanMoveLocked(c))
            return false;
        budgetHandOver[c].budget = std::move(budget);
        return true;
    }

    // The same, with the connection's message cap (0 means maxMessageBytes), which the receive thread sets as it
    // takes the budget over. An owner that raises the cap of a connection it has just authenticated, as it moves the
    // connection from a small allowance to the user's budget, passes both here. Raised at once
    // (setConnectionMaxMessageBytes) while the budget waited for the connection's next turn, a message the receive
    // thread was reading then could be inflated to the raised cap and charged to the allowance.
    bool setConnectionReceiveBudget(uint32_t c, std::shared_ptr<websocketReceiveBudget> budget, uint32_t messageBytes)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        if (!budgetCanMoveLocked(c))
            return false;
        connectionHandOver& handOver = budgetHandOver[c];
        handOver.budget = std::move(budget);
        handOver.maxMessageBytes = messageBytes != 0 ? messageBytes : maxMessageBytes;
        return true;
    }

    // Startup setting: an unfinished message averages bytesPerSec since its first bytes once graceMs have passed,
    // or its connection closes with 1008; a rate of 0 turns it off (the default). A peer otherwise held a message
    // just under the cap in memory for as long as it liked. 8 KB a second is a 64 kbit/s uplink, on which a 16 MB
    // upload takes about 35 minutes.
    void setMessageArrival(int graceMs, uint32_t bytesPerSec)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        arrivalGraceMs = graceMs;
        minArrivalBytesPerSec = bytesPerSec;
    }

    // Startup setting: how soon after accept a socket's first byte (a TLS ClientHello, or the HTTP request) comes,
    // or its handshake ends and gives its place back; 0 or less (the default) waits for the whole handshake time
    // (setHandshakeTimeoutMs). One byte meets it; the rest of the handshake has the whole handshake time.
    void setHandshakeFirstByteMs(int ms)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        handshakeFirstByteMs = ms;
    }

    // Startup setting: how long one handshake (TLS, the HTTP request, and the reply) may take in all, from when a
    // handshake thread takes it; 0 or less means kHandshakeTimeoutMs (the default, 10 s). A peer that sends a byte
    // and stops holds its handshake place and thread this long.
    void setHandshakeTimeoutMs(int ms)
    {
        std::lock_guard<std::mutex> guard(connectionsMutex);
        handshakeTimeoutMs = ms > 0 ? ms : kHandshakeTimeoutMs;
    }
};
