#pragma once

#include "libsocket/Socket.h"

#include <chrono>
#include <thread>
#include <vector>
#include <random>

#ifdef _WIN32
//for SHA1
#include <wincrypt.h>

#pragma comment(lib, "Crypt32")
#else
#include <openssl/sha.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/buffer.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/kdf.h>
#include <openssl/hmac.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

#include "libwebutil/WebUtil.h"

class TLSsession
{
    SSL* ssl = nullptr;
    // Records this session has read (each counted at its header, whatever it turns out to hold: data, nothing, or a
    // handshake message) and KeyUpdate messages among them. OpenSSL's message callback counts them (countRead).
    uint64_t recordsRead = 0;
    uint64_t keyUpdatesRead = 0;
    // Socket reads (recv calls) the SSL_read under way may still make, or -1 for no limit (the handshake). Past them
    // the read BIO's callback answers as a socket with nothing more to read (limitReads), so the SSL_read stops where
    // it is and the next turn goes on from there: one SSL_read went through as many records as the socket held of
    // the ones that give the reader nothing (up to 32 empty ones before each other record, and up to 32 KeyUpdates),
    // about a millisecond of the receive thread (review gateway-4-3, H1).
    int socketReadsLeft = -1;

    static SSL_CTX* ctx;
    static bool inited;
    // The oldest TLS version the context accepts (setMinimumVersion): TLS 1.2 unless the owner asks for another.
    static int minimumVersion;

    // A record is two socket reads (its header, then the rest), and one more finds the socket empty: four records'
    // worth for one SSL_read, where an honest peer's SSL_read takes one record.
    static constexpr int kSocketReadsPerReceive = 8;

    static long limitReads(BIO* b, int oper, const char* argp, size_t len, int argi, long argl, int ret,
                           size_t* processed)
    {
        (void)argp;
        (void)len;
        (void)argi;
        (void)argl;
        (void)processed;
        if (oper != BIO_CB_READ)
            return ret;
        TLSsession* session = reinterpret_cast<TLSsession*>(BIO_get_callback_arg(b));
        if (session == nullptr || session->socketReadsLeft < 0)
            return ret;
        if (session->socketReadsLeft == 0)
        {
            BIO_set_retry_read(b);
            return -1;
        }
        session->socketReadsLeft -= 1;
        return ret;
    }

    // Where the callbacks count: this session, wherever it has moved to.
    void pointCallbacksHere()
    {
        if (!ssl)
            return;
        SSL_set_msg_callback_arg(ssl, this);
        if (BIO* rbio = SSL_get_rbio(ssl))
            BIO_set_callback_arg(rbio, reinterpret_cast<char*>(this));
    }

    static void countRead(int writing, int version, int contentType, const void* buf, size_t len, SSL* s, void* arg)
    {
        (void)version;
        (void)s;
        if (writing != 0 || arg == nullptr)
            return;
        TLSsession* session = static_cast<TLSsession*>(arg);
        if (contentType == SSL3_RT_HEADER)
            session->recordsRead += 1;
        else if (contentType == SSL3_RT_HANDSHAKE && len > 0 &&
                 static_cast<const unsigned char*>(buf)[0] == SSL3_MT_KEY_UPDATE)
            session->keyUpdatesRead += 1;
    }
public:
    static void init(const std::string& certificate, const std::string& privateKey)
    {
        if (!inited && !ctx)
        {
            SSL_library_init();
            OpenSSL_add_all_algorithms();
            SSL_load_error_strings();
            ERR_load_crypto_strings();

            ctx = SSL_CTX_new(TLS_server_method());
            if (!ctx)
            {
                std::cerr << "SSL ctx new failed" << std::endl;
                ERR_print_errors_fp(stderr);
                return;
            }
            if (SSL_CTX_set_min_proto_version(ctx, minimumVersion) != 1)
            {
                std::cerr << "SSL ctx set min proto version failed" << std::endl;
                ERR_print_errors_fp(stderr);
            }
            SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
            SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY | SSL_MODE_RELEASE_BUFFERS |
                SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
            SSL_CTX_set1_groups_list(ctx, "X25519:P-256");
            // TLS 1.3 suites go through set_ciphersuites; set_cipher_list is 1.2-and-below.
            if (SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") != 1)
            {
                std::cerr << "SSL ctx set ciphersuites failed" << std::endl;
                ERR_print_errors_fp(stderr);
                return;
            }
            if (SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305") != 1)
            {
                std::cerr << "SSL ctx set cipher list failed" << std::endl;
                ERR_print_errors_fp(stderr);
                return;
            }

            if (FILE* file = fopen(certificate.c_str(), "r"))
            {
                fclose(file);
            }
            else
            {
                std::cerr << "Can't open certificate using file: " << certificate << std::endl;
            }

            if (FILE* file = fopen(privateKey.c_str(), "r"))
            {
                fclose(file);
            }
            else
            {
                std::cerr << "Can't open privateKey using file: " << privateKey << std::endl;
            }

            if (SSL_CTX_use_certificate_chain_file(ctx, certificate.c_str()) <= 0)
            {
                std::cerr << "SSL ctx use certificate failed" << std::endl;
                ERR_print_errors_fp(stderr);
                return;
            }

            if (SSL_CTX_use_PrivateKey_file(ctx, privateKey.c_str(), SSL_FILETYPE_PEM) <= 0)
            {
                std::cerr << "SSL ctx use privatekey failed" << std::endl;
                ERR_print_errors_fp(stderr);
                return;
            }

            std::cout << "SSL init done" << std::endl;
            ERR_print_errors_fp(stderr);

            inited = true;
        }
    }

    // The oldest TLS version this process's TLS servers accept: one context serves them all. TLS1_2_VERSION unless set;
    // before or after init(), and before the servers start, as each handshake reads it from the context. False when
    // OpenSSL refuses the version, which leaves the one before. A TLS 1.2 peer can make the server write a warning
    // alert for each ClientHello it sends after the handshake, which no receive budget counts (review gateway-4-4, H2).
    static bool setMinimumVersion(int version)
    {
        if (version == minimumVersion)
            return true;
        if (ctx && SSL_CTX_set_min_proto_version(ctx, version) != 1)
        {
            std::cerr << "SSL ctx set min proto version failed" << std::endl;
            ERR_print_errors_fp(stderr);
            return false;
        }
        minimumVersion = version;
        return true;
    }

    static void cleanup()
    {
        if (inited)
        {
            if(ctx) SSL_CTX_free(ctx);
            EVP_cleanup();
            ERR_free_strings();

            inited = false;
        }
    }

    int receiveMessage(char* buf, int len, bool singleRecv = false)
    {
        if (!inited || !ctx || !ssl) return -1;

        //TODO look into SSL's state machine way of working....

        int bytesReceived = 0;
        while (bytesReceived < len)
        {
            // SSL_get_error reads the thread's error queue first. One thread serves every
            // connection, and a peer that dropped without a TLS close left its "unexpected
            // eof" there: the next connection's "want more data" read as that error, and a
            // healthy upload was closed in the middle.
            ERR_clear_error();
            socketReadsLeft = kSocketReadsPerReceive;
            int ret = SSL_read(ssl, buf + bytesReceived, len - bytesReceived);
            socketReadsLeft = -1;

            if (ret == 0)
            {
                int mode = SSL_get_shutdown(ssl);
                if(mode == SSL_RECEIVED_SHUTDOWN)
                {
                    std::cerr << "SSL receive connection closed by other side" << std::endl;
                    return -3;
                }
                else if(mode == SSL_SENT_SHUTDOWN)
                {
                    std::cerr << "SSL receive connection closed by us" << std::endl;
                    return -2;
                }
                else
                {
                    return -1;
                }
            }
            else if (ret < 0)
            {
                int errorCode = SSL_get_error(ssl, ret);
                if (errorCode == SSL_ERROR_WANT_READ || errorCode == SSL_ERROR_WANT_WRITE)
                {
                    // More socket data is required. Do not spin.
                    return bytesReceived > 0 ? bytesReceived : socket::kWouldBlock;
                }
                else if (errorCode == SSL_ERROR_SYSCALL)
                {
                    uint32_t err = ERR_get_error();

                    if (!err)
                    {
                        // connection was probably just closed abruptly if there's no error
                        return -1;
                    }
                }

                std::cerr << "SSL receive failed " << errorCode << std::endl;
                ERR_print_errors_fp(stderr);
                return -1;
            }

            bytesReceived += ret;

            if (singleRecv)
            {
                break;
            }
        }

        return bytesReceived;
    }

    // What this session has read from its socket: its bytes (records whole, their headers, padding and tags
    // included, and records that gave no application data, such as empty ones and KeyUpdates), its records, and the
    // KeyUpdate messages among them. websocketConnection charges each read by them.
    struct ReadCounts
    {
        uint64_t bytes = 0;
        uint64_t records = 0;
        uint64_t keyUpdates = 0;
    };

    // Record bytes OpenSSL holds unprocessed, or plaintext it has not handed over: a read gets something without the
    // socket.
    bool hasPendingInput() const
    {
        return ssl && SSL_has_pending(ssl) == 1;
    }

    ReadCounts readCounts() const
    {
        ReadCounts counts;
        if (ssl)
        {
            counts.bytes = BIO_number_read(SSL_get_rbio(ssl));
            counts.records = recordsRead;
            counts.keyUpdates = keyUpdatesRead;
        }
        return counts;
    }

    int sendMessage(const char* buf, int len)
    {
        if (!inited || !ctx || !ssl) return -1;

        int bytesSent = 0;
        while (bytesSent < len)
        {
            ERR_clear_error();
            int ret = SSL_write(ssl, buf + bytesSent, len - bytesSent);

            if (ret == 0)
            {
                int mode = SSL_get_shutdown(ssl);
                if(mode == SSL_RECEIVED_SHUTDOWN)
                {
                    std::cerr << "SSL send connection closed by other side" << std::endl;
                    return -3;
                }
                else if(mode == SSL_SENT_SHUTDOWN)
                {
                    std::cerr << "SSL send connection closed by us" << std::endl;
                    return -2;
                }
                else
                {
                    return -1;
                }
            }
            else if (ret < 0)
            {
                int errorCode = SSL_get_error(ssl, ret);
                if (errorCode == SSL_ERROR_WANT_READ || errorCode == SSL_ERROR_WANT_WRITE)
                {
                    return bytesSent > 0 ? bytesSent : socket::kWouldBlock;
                }
                else if (errorCode == SSL_ERROR_SYSCALL)
                {
                    uint32_t err = ERR_peek_error();

                    if (!err)
                    {
                        // connection was probably just closed abruptly if there's no error
                        return -1;
                    }
                }

                std::cerr << "SSL send failed " << errorCode << std::endl;
                ERR_print_errors_fp(stderr);
                return -1;
            }

            bytesSent += ret;
        }

        return bytesSent;
    }

    // Runs the server side of the TLS handshake on a non-blocking socket and gives up at
    // deadline. A blocking SSL_accept waited for the ClientHello for as long as the peer
    // liked, so a few connections that sent nothing held every handshake thread.
    bool handshake(class socket& s, std::chrono::steady_clock::time_point deadline)
    {
        if (!ctx || !inited || ssl) return false;

        ssl =  SSL_new(ctx);
        
        if (!ssl)
        {
            std::cerr << "SSL new failed" << std::endl;
            ERR_print_errors_fp(stderr);
            return false;
        }

        if (SSL_set_fd(ssl, *(int*)&s) <= 0)
        {
            std::cerr << "SSL set fd failed" << std::endl;
            ERR_print_errors_fp(stderr);
            return false;
        }

        SSL_set_msg_callback(ssl, countRead);
        if (BIO* rbio = SSL_get_rbio(ssl))
            BIO_set_callback_ex(rbio, limitReads);
        pointCallbacksHere();
        SSL_set_accept_state(ssl);

        for (;;)
        {
            ERR_clear_error();
            const int ret = SSL_accept(ssl);
            if (ret == 1)
                break;
            const int errorCode = SSL_get_error(ssl, ret);
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
            {
                std::cerr << "SSL handshake timed out" << std::endl;
                return false;
            }
            const int remainingMs =
                (int)std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count() + 1;
            if (errorCode == SSL_ERROR_WANT_READ)
            {
                if (s.waitReadable(remainingMs) <= 0)
                {
                    std::cerr << "SSL handshake timed out" << std::endl;
                    return false;
                }
                continue;
            }
            if (errorCode == SSL_ERROR_WANT_WRITE)
            {
                // The send buffer is full; it drains in well under the deadline.
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            std::cerr << "SSL accept failed" << std::endl;
            ERR_print_errors_fp(stderr);
            return false;
        }

        std::cout << "SSL handshake done" << std::endl;
        ERR_print_errors_fp(stderr);

        return true;
    }

    void close(bool clean = true)
    {
        if (!ssl)
            return;

        if (clean)
        {
            ERR_clear_error();
            int ret = SSL_shutdown(ssl);
            // ret 0 means the peer close_notify is still outstanding. The TCP
            // socket is closed by the caller, so the SSL object must not leak.
            if (ret < 0)
            {
                int errorCode = SSL_get_error(ssl, ret);
                if (errorCode != SSL_ERROR_WANT_READ && errorCode != SSL_ERROR_WANT_WRITE)
                {
                    std::cerr << "SSL shutdown failed " << errorCode << std::endl;
                    ERR_print_errors_fp(stderr);
                }
            }
        }

        SSL_free(ssl);
        ssl = nullptr;
    }

    TLSsession() = default;

    ~TLSsession()
    {
        if (ssl)
        {
            SSL_free(ssl);
            ssl = nullptr;
        }
    }

    TLSsession(const TLSsession&) = delete;
    TLSsession& operator=(const TLSsession&) = delete;

    // The callbacks' argument follows the session: it is where countRead counts and limitReads limits.
    TLSsession(TLSsession&& other) noexcept
        : ssl(other.ssl)
        , recordsRead(other.recordsRead)
        , keyUpdatesRead(other.keyUpdatesRead)
    {
        other.ssl = nullptr;
        pointCallbacksHere();
    }

    TLSsession& operator=(TLSsession&& other) noexcept
    {
        if (this != &other)
        {
            close(false);
            ssl = other.ssl;
            recordsRead = other.recordsRead;
            keyUpdatesRead = other.keyUpdatesRead;
            other.ssl = nullptr;
            pointCallbacksHere();
        }
        return *this;
    }
};

SSL_CTX* TLSsession::ctx = nullptr;
bool TLSsession::inited = false;
int TLSsession::minimumVersion = TLS1_2_VERSION;