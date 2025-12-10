#define _WINSOCK_DEPRECATED_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <process.h>
#include <stdlib.h>
#include <stdio.h>
#include <malloc.h>
#include <wincrypt.h>
#include "esocket.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

#define RECV_BUFFER_SIZE 4096
#define ACCUM_BUFFER_SIZE 65537
#define INITIAL_ACCEPTS 32

typedef enum {
    OP_ACCEPT,
    OP_CONNECT,
    OP_READ,
    OP_WRITE
} io_op_type;

typedef struct {
    OVERLAPPED ol;
    WSABUF wsa_buf;
    io_op_type op;
    struct es_context* ctx;
} io_context_t;

struct es_context {
    SLIST_ENTRY list_entry;
    SOCKET socket;
    es_callback_t cb;
    void* userdata;
    long closing;
    long ref_count;
    int is_websocket;
    int ws_handshaked;
    char* accum_buffer;
    int accum_len;
    char read_buffer[RECV_BUFFER_SIZE];
    io_context_t read_io;
};

typedef struct {
    SLIST_ENTRY list_entry;
    io_context_t io;
    void* alloc_buf;
} es_request_t;

typedef struct es_listener {
    struct es_listener* next;
    SOCKET socket;
    es_callback_t cb;
    int is_websocket;
} es_listener_t;

static HANDLE g_iocp = NULL;
static SLIST_HEADER g_context_pool;
static SLIST_HEADER g_request_pool;
static LPFN_ACCEPTEX g_accept_ex = NULL;
static LPFN_CONNECTEX g_connect_ex = NULL;
static LPFN_DISCONNECTEX g_disconnect_ex = NULL;
static SYSTEM_INFO g_sys_info;
static es_listener_t* g_listeners = NULL;

static int base64_encode(const uint8_t* input, DWORD input_len, char* output, DWORD* output_len) {
    if(!CryptBinaryToStringA(input, input_len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, output, output_len))
        return 0;
    return 1;
}

static int ws_handshake(const char* request, size_t req_len, char* response, size_t* res_len) {
    (void)req_len;
    const char* key_header = "Sec-WebSocket-Key: ";
    const char* magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    char* start = strstr(request, key_header);
    if(!start) return 0;
    start += strlen(key_header);
    char* end = strstr(start, "\r\n");
    if(!end) return 0;
    char key[128];
    size_t key_len = end - start;
    if(key_len >= sizeof(key)) return 0;
    memcpy(key, start, key_len);
    key[key_len] = 0;
    char combined[256];
    snprintf(combined, sizeof(combined), "%s%s", key, magic);
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    DWORD hash_len = 20;
    uint8_t hash[20];
    if(!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) return 0;
    if(!CryptCreateHash(hProv, CALG_SHA1, 0, 0, &hHash)) {
        CryptReleaseContext(hProv, 0);
        return 0;
    }
    if(!CryptHashData(hHash, (BYTE*)combined, (DWORD)strlen(combined), 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return 0;
    }
    if(!CryptGetHashParam(hHash, HP_HASHVAL, hash, &hash_len, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return 0;
    }
    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    char accept_key[64];
    DWORD accept_len = sizeof(accept_key);
    if(!base64_encode(hash, hash_len, accept_key, &accept_len)) return 0;
    int n = snprintf(response, *res_len,
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: %s\r\n\r\n", accept_key);
    if(n < 0 || (size_t)n >= *res_len) return 0;
    *res_len = n;
    return 1;
}

static void ws_mask_payload(uint8_t* payload, uint64_t len, const uint8_t* mask_key) {
    for(uint64_t i = 0; i < len; ++i) {
        payload[i] ^= mask_key[i % 4];
    }
}

static es_context_t* context_alloc(void) {
    PSLIST_ENTRY entry = InterlockedPopEntrySList(&g_context_pool);
    if(entry) {
        return (es_context_t*)entry;
    }
    return (es_context_t*)_aligned_malloc(sizeof(es_context_t), MEMORY_ALLOCATION_ALIGNMENT);
}

static es_context_t* context_create(void) {
    es_context_t* ctx = context_alloc();
    if(ctx) {
        memset(ctx, 0, sizeof(es_context_t));
        ctx->ref_count = 1;
        ctx->socket = INVALID_SOCKET;
        ctx->accum_buffer = (char*)malloc(ACCUM_BUFFER_SIZE);
        if(!ctx->accum_buffer) {
            _aligned_free(ctx);
            return NULL;
        }
    }
    return ctx;
}

static void context_free(es_context_t* ctx) {
    if(ctx) {
        if(ctx->socket != INVALID_SOCKET) {
            closesocket(ctx->socket);
            ctx->socket = INVALID_SOCKET;
        }
        if(ctx->accum_buffer) {
            free(ctx->accum_buffer);
            ctx->accum_buffer = NULL;
        }
        InterlockedPushEntrySList(&g_context_pool, &ctx->list_entry);
    }
}

static es_request_t* request_alloc(void) {
    PSLIST_ENTRY entry = InterlockedPopEntrySList(&g_request_pool);
    if(entry) {
        return (es_request_t*)entry;
    }
    return (es_request_t*)_aligned_malloc(sizeof(es_request_t), MEMORY_ALLOCATION_ALIGNMENT);
}

static void request_free(es_request_t* req) {
    if(req) {
        InterlockedPushEntrySList(&g_request_pool, &req->list_entry);
    }
}

static void context_add_ref(es_context_t* ctx) {
    InterlockedIncrement(&ctx->ref_count);
}

static void context_release(es_context_t* ctx) {
    if(InterlockedDecrement(&ctx->ref_count) == 0) {
        context_free(ctx);
    }
}

static void post_recv(es_context_t* ctx) {
    DWORD flags = 0;
    DWORD received = 0;
    ZeroMemory(&ctx->read_io.ol, sizeof(OVERLAPPED));
    ctx->read_io.op = OP_READ;
    ctx->read_io.wsa_buf.buf = ctx->read_buffer;
    ctx->read_io.wsa_buf.len = RECV_BUFFER_SIZE;
    ctx->read_io.ctx = ctx;
    context_add_ref(ctx);
    if(WSARecv(ctx->socket, &ctx->read_io.wsa_buf, 1, &received, &flags, &ctx->read_io.ol, NULL) == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if(err != ERROR_IO_PENDING) {
            context_release(ctx);
            es_event_t evt = {0};
            evt.type = ES_EVENT_ERROR;
            evt.client = ctx;
            evt.error = err;
            if(ctx->cb) ctx->cb(&evt);
            es_close(ctx);
        }
    }
}

static size_t ws_make_frame(int opcode, const void* data, size_t len, uint8_t* out_buffer, size_t out_len) {
    size_t head_len = 2;
    if(len >= 65536) head_len += 8;
    else if(len >= 126) head_len += 2;
    if(out_len < head_len + len) return 0;
    out_buffer[0] = 0x80 | (opcode & 0x0F);
    if(len >= 65536) {
        out_buffer[1] = 127;
        for(int i = 0; i < 8; ++i) {
            out_buffer[2 + i] = (uint8_t)((len >> ((7 - i) * 8)) & 0xFF);
        }
    } else if(len >= 126) {
        out_buffer[1] = 126;
        out_buffer[2] = (uint8_t)((len >> 8) & 0xFF);
        out_buffer[3] = (uint8_t)(len & 0xFF);
    } else {
        out_buffer[1] = (uint8_t)len;
    }
    if(len > 0) {
        memcpy(out_buffer + head_len, data, len);
    }
    return head_len + len;
}

static void handle_websocket_frame(es_context_t* ctx, const char* data, size_t len) {
    if(ctx->accum_len + len > ACCUM_BUFFER_SIZE) {
        es_close(ctx);
        return;
    }
    memcpy(ctx->accum_buffer + ctx->accum_len, data, len);
    ctx->accum_len += (int)len;
    size_t processed = 0;
    uint8_t* buf = (uint8_t*)ctx->accum_buffer;
    size_t total = ctx->accum_len;
    while(total - processed >= 2) {
        size_t head_start = processed;
        uint8_t b0 = buf[processed];
        uint8_t b1 = buf[processed + 1];
        processed += 2;
        int opcode = b0 & 0x0F;
        int mask = (b1 & 0x80) ? 1 : 0;
        uint64_t payload_len = b1 & 0x7F;
        if(payload_len == 126) {
            if(total - processed < 2) { processed = head_start; break; }
            payload_len = (buf[processed] << 8) | buf[processed + 1];
            processed += 2;
        } else if(payload_len == 127) {
            if(total - processed < 8) { processed = head_start; break; }
            payload_len = 0;
            for(int i = 0; i < 8; ++i) payload_len = (payload_len << 8) | buf[processed + i];
            processed += 8;
        }
        uint8_t masking_key[4] = {0};
        if(mask) {
            if(total - processed < 4) { processed = head_start; break; }
            memcpy(masking_key, &buf[processed], 4);
            processed += 4;
        }
        if(total - processed < payload_len) { processed = head_start; break; }
        if(opcode == 0x8) {
            es_close(ctx);
            return;
        } else if(opcode == 0x1 || opcode == 0x2) {
            uint8_t* payload = &buf[processed];
            if(mask) ws_mask_payload(payload, payload_len, masking_key);
            es_event_t evt = {0};
            evt.type = ES_EVENT_DATA;
            evt.client = ctx;
            evt.data = (const char*)payload;
            evt.len = (size_t)payload_len;
            if(ctx->cb) ctx->cb(&evt);
        }
        processed += (size_t)payload_len;
    }
    if(processed < total) {
        memmove(ctx->accum_buffer, ctx->accum_buffer + processed, total - processed);
        ctx->accum_len = (int)(total - processed);
    } else {
        ctx->accum_len = 0;
    }
}

static void handle_tcp_frame(es_context_t* ctx, const char* data, size_t len) {
    if(ctx->accum_len + len > ACCUM_BUFFER_SIZE) {
        es_close(ctx);
        return;
    }
    memcpy(ctx->accum_buffer + ctx->accum_len, data, len);
    ctx->accum_len += (int)len;
    size_t processed = 0;
    uint8_t* buf = (uint8_t*)ctx->accum_buffer;
    size_t total = ctx->accum_len;
    while(total - processed >= 2) {
        uint16_t msg_len = *(uint16_t*)(buf + processed);
        if(total - processed < 2 + msg_len) {
            break;
        }
        processed += 2;
        es_event_t evt = {0};
        evt.type = ES_EVENT_DATA;
        evt.client = ctx;
        evt.data = (const char*)(buf + processed);
        evt.len = msg_len;
        if(ctx->cb) ctx->cb(&evt);
        processed += msg_len;
    }
    if(processed < total) {
        memmove(ctx->accum_buffer, ctx->accum_buffer + processed, total - processed);
        ctx->accum_len = (int)(total - processed);
    } else {
        ctx->accum_len = 0;
    }
}

static int post_accept(es_listener_t* listener) {
    es_context_t* ctx = context_create();
    if(!ctx) return -1;
    ctx->socket = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if(ctx->socket == INVALID_SOCKET) {
        context_free(ctx);
        return -1;
    }
    ctx->cb = listener->cb;
    ctx->is_websocket = listener->is_websocket;
    ctx->read_io.ctx = ctx;
    ctx->read_io.op = OP_ACCEPT;
    if(!CreateIoCompletionPort((HANDLE)ctx->socket, g_iocp, (ULONG_PTR)ctx, 0)) {
        context_free(ctx);
        return -1;
    }
    DWORD bytes = 0;
    int addr_len = sizeof(struct sockaddr_in) + 16;
    context_add_ref(ctx);
    if(!g_accept_ex(listener->socket, ctx->socket, ctx->read_buffer, 0, addr_len, addr_len, &bytes, &ctx->read_io.ol)) {
        int err = WSAGetLastError();
        if(err != ERROR_IO_PENDING) {
            context_release(ctx);
            context_release(ctx);
            return -1;
        }
    }
    return 0;
}

static unsigned int __stdcall worker_thread(void* arg) {
    (void)arg;
    DWORD bytes_transferred;
    ULONG_PTR completion_key;
    LPOVERLAPPED overlapped;
    while(1) {
        BOOL result = GetQueuedCompletionStatus(g_iocp, &bytes_transferred, &completion_key, &overlapped, INFINITE);
        if(!overlapped) {
            DWORD err = GetLastError();
            if(err == ERROR_ABANDONED_WAIT_0 || err == ERROR_INVALID_HANDLE) break;
            continue;
        }
        io_context_t* io_ctx = (io_context_t*)overlapped;
        es_context_t* ctx = io_ctx->ctx;
        if(!result || (bytes_transferred == 0 && io_ctx->op != OP_ACCEPT && io_ctx->op != OP_CONNECT && io_ctx->op != OP_WRITE)) {
            if(io_ctx->op == OP_WRITE) {
                es_request_t* req = (es_request_t*)((char*)io_ctx - offsetof(es_request_t, io));
                if(req->alloc_buf) free(req->alloc_buf);
                request_free(req);
            }
            es_close(ctx);
            context_release(ctx);
            continue;
        }
        switch(io_ctx->op) {
            case OP_ACCEPT: {
                es_listener_t* listener = (es_listener_t*)completion_key;
                if(setsockopt(ctx->socket, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char*)&listener->socket, sizeof(listener->socket)) != 0) {
                    es_close(ctx);
                } else {
                    BOOL nodelay = TRUE;
                    setsockopt(ctx->socket, IPPROTO_TCP, TCP_NODELAY, (const char*)&nodelay, sizeof(nodelay));
                    es_event_t evt = {0};
                    evt.type = ES_EVENT_CONNECT;
                    evt.client = ctx;
                    if(!ctx->is_websocket) {
                        if(ctx->cb) ctx->cb(&evt);
                    }
                    post_recv(ctx);
                }
                context_release(ctx);
                post_accept(listener);
                break;
            }
            case OP_CONNECT: {
                if(setsockopt(ctx->socket, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0) != 0) {
                    es_close(ctx);
                } else {
                    BOOL nodelay = TRUE;
                    setsockopt(ctx->socket, IPPROTO_TCP, TCP_NODELAY, (const char*)&nodelay, sizeof(nodelay));
                    es_event_t evt = {0};
                    evt.type = ES_EVENT_CONNECT;
                    evt.client = ctx;
                    if(!ctx->is_websocket) {
                        if(ctx->cb) ctx->cb(&evt);
                    }
                    post_recv(ctx);
                }
                context_release(ctx);
                break;
            }
            case OP_READ: {
                if(ctx->is_websocket) {
                    if(!ctx->ws_handshaked) {
                        if(ctx->accum_len + bytes_transferred > ACCUM_BUFFER_SIZE) {
                             es_close(ctx);
                        } else {
                            memcpy(ctx->accum_buffer + ctx->accum_len, ctx->read_buffer, bytes_transferred);
                            ctx->accum_len += bytes_transferred;
                            ctx->accum_buffer[ctx->accum_len] = 0;
                            if(strstr(ctx->accum_buffer, "\r\n\r\n")) {
                                char response[1024];
                                size_t res_len = sizeof(response);
                                if(ws_handshake(ctx->accum_buffer, ctx->accum_len, response, &res_len)) {
                                    es_request_t* req = request_alloc();
                                    if(req) {
                                        req->alloc_buf = malloc(res_len);
                                        if(req->alloc_buf) {
                                            memcpy(req->alloc_buf, response, res_len);
                                            ZeroMemory(&req->io.ol, sizeof(OVERLAPPED));
                                            req->io.op = OP_WRITE;
                                            req->io.wsa_buf.buf = (char*)req->alloc_buf;
                                            req->io.wsa_buf.len = (ULONG)res_len;
                                            req->io.ctx = ctx;
                                            DWORD sent = 0;
                                            context_add_ref(ctx);
                                            if(WSASend(ctx->socket, &req->io.wsa_buf, 1, &sent, 0, &req->io.ol, NULL) == SOCKET_ERROR) {
                                                if(WSAGetLastError() != ERROR_IO_PENDING) {
                                                    context_release(ctx);
                                                    free(req->alloc_buf);
                                                    request_free(req);
                                                }
                                            }
                                        } else {
                                            request_free(req);
                                            es_close(ctx);
                                        }
                                    }
                                    ctx->ws_handshaked = 1;
                                    ctx->accum_len = 0;
                                    es_event_t cevt = {0};
                                    cevt.type = ES_EVENT_CONNECT;
                                    cevt.client = ctx;
                                    if(ctx->cb) ctx->cb(&cevt);
                                } else {
                                    es_close(ctx);
                                }
                            }
                        }
                    } else {
                        handle_websocket_frame(ctx, ctx->read_buffer, bytes_transferred);
                    }
                } else {
                    handle_tcp_frame(ctx, ctx->read_buffer, bytes_transferred);
                }
                context_release(ctx);
                post_recv(ctx);
                break;
            }
            case OP_WRITE: {
                es_request_t* req = (es_request_t*)((char*)io_ctx - offsetof(es_request_t, io));
                if(req->alloc_buf) free(req->alloc_buf);
                request_free(req);
                context_release(ctx);
                break;
            }
        }
    }
    return 0;
}

static void load_extensions(SOCKET s) {
    GUID guid_accept_ex = WSAID_ACCEPTEX;
    GUID guid_connect_ex = WSAID_CONNECTEX;
    GUID guid_disconnect_ex = WSAID_DISCONNECTEX;
    DWORD bytes;
    WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid_accept_ex, sizeof(guid_accept_ex), &g_accept_ex, sizeof(g_accept_ex), &bytes, NULL, NULL);
    WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid_connect_ex, sizeof(guid_connect_ex), &g_connect_ex, sizeof(g_connect_ex), &bytes, NULL, NULL);
    WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid_disconnect_ex, sizeof(guid_disconnect_ex), &g_disconnect_ex, sizeof(g_disconnect_ex), &bytes, NULL, NULL);
}

int es_init(int num_threads) {
    WSADATA wsa_data;
    if(WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) return -1;
    g_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, num_threads);
    if(!g_iocp) return -1;
    InitializeSListHead(&g_context_pool);
    InitializeSListHead(&g_request_pool);
    GetSystemInfo(&g_sys_info);
    if(num_threads <= 0) num_threads = g_sys_info.dwNumberOfProcessors * 2;
    for(int i = 0; i < num_threads; ++i) {
        HANDLE th = (HANDLE)_beginthreadex(NULL, 0, worker_thread, NULL, 0, NULL);
        if(th) CloseHandle(th);
    }
    SOCKET dummy = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(dummy != INVALID_SOCKET) {
        load_extensions(dummy);
        closesocket(dummy);
    }
    return 0;
}

int es_listen_ws(const char* ip, uint16_t port, es_callback_t cb) {
    int res = es_listen(ip, port, cb);
    if(res == 0 && g_listeners) {
        g_listeners->is_websocket = 1;
    }
    return res;
}

int es_listen(const char* ip, uint16_t port, es_callback_t cb) {
    es_listener_t* l = (es_listener_t*)malloc(sizeof(es_listener_t));
    if(!l) return -1;
    l->cb = cb;
    l->socket = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if(l->socket == INVALID_SOCKET) {
        free(l);
        return -1;
    }
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = (ip && *ip) ? inet_addr(ip) : INADDR_ANY;
    if(bind(l->socket, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        closesocket(l->socket);
        free(l);
        return -1;
    }
    if(listen(l->socket, SOMAXCONN) != 0) {
        closesocket(l->socket);
        free(l);
        return -1;
    }
    if(!CreateIoCompletionPort((HANDLE)l->socket, g_iocp, (ULONG_PTR)l, 0)) {
        closesocket(l->socket);
        free(l);
        return -1;
    }
    l->next = g_listeners;
    g_listeners = l;
    l->is_websocket = 0;
    for(int i = 0; i < INITIAL_ACCEPTS; ++i) {
        if(post_accept(l) != 0) {
            if(i == 0) return -1;
            break;
        }
    }
    return 0;
}

int es_connect(const char* ip, uint16_t port, es_callback_t cb) {
    es_context_t* ctx = context_create();
    if(!ctx) return -1;
    ctx->socket = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if(ctx->socket == INVALID_SOCKET) {
        context_free(ctx);
        return -1;
    }
    ctx->cb = cb;
    ctx->read_io.ctx = ctx;
    ctx->read_io.op = OP_CONNECT;
    struct sockaddr_in bind_addr = {0};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = INADDR_ANY;
    bind_addr.sin_port = 0;
    if(bind(ctx->socket, (struct sockaddr*)&bind_addr, sizeof(bind_addr)) != 0) {
        context_free(ctx);
        return -1;
    }
    if(!CreateIoCompletionPort((HANDLE)ctx->socket, g_iocp, (ULONG_PTR)ctx, 0)) {
        context_free(ctx);
        return -1;
    }
    struct sockaddr_in target = {0};
    target.sin_family = AF_INET;
    target.sin_addr.s_addr = inet_addr(ip);
    target.sin_port = htons(port);
    context_add_ref(ctx);
    if(!g_connect_ex(ctx->socket, (struct sockaddr*)&target, sizeof(target), NULL, 0, NULL, &ctx->read_io.ol)) {
        if(WSAGetLastError() != ERROR_IO_PENDING) {
            context_release(ctx);
            context_free(ctx);
            return -1;
        }
    }
    return 0;
}

int es_send(es_context_t* ctx, const void* data, size_t len) {
    if(!ctx || ctx->socket == INVALID_SOCKET) return -1;
    es_request_t* req = request_alloc();
    if(!req) return -1;
    if(ctx->is_websocket) {
        size_t est_frame_len = len + 10;
        req->alloc_buf = malloc(est_frame_len);
        if(!req->alloc_buf) {
            request_free(req);
            return -1;
        }
        size_t frame_len = ws_make_frame(0x2, data, len, (uint8_t*)req->alloc_buf, est_frame_len);
        ZeroMemory(&req->io.ol, sizeof(OVERLAPPED));
        req->io.op = OP_WRITE;
        req->io.wsa_buf.buf = (char*)req->alloc_buf;
        req->io.wsa_buf.len = (ULONG)frame_len;
    } else {
        if(len > 0xFFFF) {
            request_free(req);
            return -1;
        }
        req->alloc_buf = malloc(len + 2);
        if(!req->alloc_buf) {
            request_free(req);
            return -1;
        }
        *(uint16_t*)req->alloc_buf = (uint16_t)len;
        memcpy((char*)req->alloc_buf + 2, data, len);
        ZeroMemory(&req->io.ol, sizeof(OVERLAPPED));
        req->io.op = OP_WRITE;
        req->io.wsa_buf.buf = (char*)req->alloc_buf;
        req->io.wsa_buf.len = (ULONG)(len + 2);
    }
    req->io.ctx = ctx;
    DWORD sent = 0;
    context_add_ref(ctx);
    if(WSASend(ctx->socket, &req->io.wsa_buf, 1, &sent, 0, &req->io.ol, NULL) == SOCKET_ERROR) {
        if(WSAGetLastError() != ERROR_IO_PENDING) {
            context_release(ctx);
            free(req->alloc_buf);
            request_free(req);
            return -1;
        }
    }
    return 0;
}

void es_close(es_context_t* ctx) {
    if(!ctx || InterlockedCompareExchange(&ctx->closing, 1, 0) == 1) return;
    if(ctx->socket != INVALID_SOCKET) {
        es_event_t evt = {0};
        evt.type = ES_EVENT_CLOSE;
        evt.client = ctx;
        if(ctx->cb) ctx->cb(&evt);
        SOCKET s = ctx->socket;
        ctx->socket = INVALID_SOCKET;
        closesocket(s);
    }
    context_release(ctx);
}

void* es_get_userdata(es_context_t* ctx) { return ctx->userdata; }
void es_set_userdata(es_context_t* ctx, void* ud) { ctx->userdata = ud; }

void es_cleanup(void) {
    if(g_iocp) {
        PostQueuedCompletionStatus(g_iocp, 0, 0, NULL);
        CloseHandle(g_iocp);
        g_iocp = NULL;
    }
    while(g_listeners) {
        es_listener_t* next = g_listeners->next;
        closesocket(g_listeners->socket);
        free(g_listeners);
        g_listeners = next;
    }
    WSACleanup();
}
