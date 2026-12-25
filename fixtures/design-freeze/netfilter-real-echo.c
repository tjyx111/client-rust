/* 物理机受控验收。规则限预绑定连接或独立测试进程的固定 Echo 目标。 */
#define _C_API
#define _NFAPI_STATIC_LIB
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "nfapi.h"

typedef NF_STATUS (NFAPI_CC *UdpPost)(ENDPOINT_ID, const unsigned char *, const char *, int, PNF_UDP_OPTIONS);
typedef NF_STATUS (NFAPI_CC *IpPost)(const char *, int, PNF_IP_PACKET_OPTIONS);
static UdpPost udp_send, udp_receive;
static NF_STATUS (NFAPI_CC *get_udp_info)(ENDPOINT_ID, PNF_UDP_CONN_INFO);
static IpPost ip_send, ip_receive;
static LONG sends, receives, errors, threads, active, initial_syn;
static LONG connect_pid, connect_local_port;
static LONG pending_state, tcp_closed_count;
static LONG max_tcp_send, max_tcp_receive;
static int normalize_checksums;
static int block_tcp;
static int reject_rule_install;
static LONG checksum_mismatch;
static LONG outbound_fin, inbound_fin, tcp_reset;
static DWORD target_pid;
static struct sockaddr_in scoped_tcp_target;
static struct in_addr scoped_tcp_source;
static ENDPOINT_ID pending_id;
static NF_TCP_CONN_INFO pending_info;
static int pend_tcp;
static int unbound_tcp;
static LONG connect_local_unspecified;
static LONG options_bytes = -1;
static int read_only;
static int defer_udp;
static int tunnel_udp;
static int reuse_udp_post;
static LONG closed_endpoint;
/* 每方向一个固定槽。post 后继续持有副本，直到探针退出。 */
static struct {
    LONG state;
    ENDPOINT_ID id;
    unsigned char remote[NF_MAX_ADDRESS_LENGTH];
    char bytes[4];
    unsigned char options[1024];
} udp_slots[2];

static void pump_udp_posts(void)
{
    for (int index = 0; index < 2; ++index) {
        if (InterlockedCompareExchange(&udp_slots[index].state, 3, 2) != 2)
            continue;
        UdpPost post = index == 0 ? udp_send : udp_receive;
        const int status = post(udp_slots[index].id, udp_slots[index].remote,
                                udp_slots[index].bytes, 4, (PNF_UDP_OPTIONS)udp_slots[index].options);
        if (reuse_udp_post) {
            /* 强制覆写调用方的三个缓冲区，观察本次真实 Echo。 */
            SecureZeroMemory(udp_slots[index].remote, sizeof(udp_slots[index].remote));
            SecureZeroMemory(udp_slots[index].bytes, sizeof(udp_slots[index].bytes));
            SecureZeroMemory(udp_slots[index].options, sizeof(udp_slots[index].options));
            printf("udp_post_reused direction=%d status=%d\n", index, status);
        }
        if (status != NF_STATUS_SUCCESS)
            InterlockedIncrement(&errors);
    }
}

static void NFAPI_CC thread_start(void) { InterlockedIncrement(&threads); }
static void NFAPI_CC thread_end(void) { InterlockedDecrement(&threads); }
static void NFAPI_CC tcp_notice(ENDPOINT_ID id, PNF_TCP_CONN_INFO info) { (void)id; (void)info; }
static void NFAPI_CC tcp_closed_notice(ENDPOINT_ID id, PNF_TCP_CONN_INFO info)
{
    (void)info;
    if (InterlockedCompareExchange(&pending_state, 0, 0) == 3 && id == pending_id)
        InterlockedIncrement(&tcp_closed_count);
}

static void NFAPI_CC tcp_conn(ENDPOINT_ID id, PNF_TCP_CONN_INFO info)
{
    struct sockaddr_in local;
    if (info != NULL && info->ip_family == AF_INET) {
        memcpy(&local, info->localAddress, sizeof(local));
        InterlockedExchange(&connect_pid, (LONG)info->processId);
        InterlockedExchange(&connect_local_port, ntohs(local.sin_port));
        InterlockedExchange(&connect_local_unspecified, local.sin_addr.s_addr == 0);
        if (pend_tcp && info->processId == target_pid && info->direction == NF_D_OUT &&
            local.sin_family == AF_INET && local.sin_port != 0 &&
            (local.sin_addr.s_addr == scoped_tcp_source.s_addr ||
             (unbound_tcp && local.sin_addr.s_addr == 0))) {
            struct sockaddr_in remote;
            memcpy(&remote, info->remoteAddress, sizeof(remote));
            if (remote.sin_family == AF_INET && remote.sin_port == scoped_tcp_target.sin_port &&
                remote.sin_addr.s_addr == scoped_tcp_target.sin_addr.s_addr &&
                InterlockedCompareExchange(&pending_state, 1, 0) == 0) {
                pending_id = id;
                pending_info = *info;
                info->filteringFlag = NF_PEND_CONNECT_REQUEST;
                InterlockedExchange(&pending_state, 2);
            }
        }
    }
}
static void NFAPI_CC tcp_buffer(ENDPOINT_ID id, const char *data, int length)
{ (void)id; (void)data; (void)length; }
static void NFAPI_CC ready(ENDPOINT_ID id) { (void)id; }
static void NFAPI_CC udp_notice(ENDPOINT_ID id, PNF_UDP_CONN_INFO info) { (void)id; (void)info; }
static void NFAPI_CC udp_closed(ENDPOINT_ID id, PNF_UDP_CONN_INFO info)
{
    (void)info;
    if (InterlockedCompareExchange(&udp_slots[0].state, 0, 0) >= 2 && id == udp_slots[0].id)
        InterlockedExchange(&closed_endpoint, 1);
}

/* 原始发包只接管一次。父进程控制线程接收经 SDK 验证的四字节回包。 */
static void pump_tunnel_post(HANDLE app, DWORD expected_pid)
{
    if (InterlockedCompareExchange(&udp_slots[0].state, 3, 2) != 2)
        return;
    NF_UDP_CONN_INFO before = {0}, after = {0};
    struct sockaddr_in local;
    if (get_udp_info(udp_slots[0].id, &before) != NF_STATUS_SUCCESS ||
        before.processId != expected_pid || before.ip_family != AF_INET) {
        InterlockedIncrement(&errors);
        return;
    }
    memcpy(&local, before.localAddress, sizeof(local));
    struct sockaddr_in remote;
    memcpy(&remote, udp_slots[0].remote, sizeof(remote));
    if (local.sin_family != AF_INET || local.sin_addr.s_addr != htonl(0xc0a83801) ||
        local.sin_port == 0 || remote.sin_family != AF_INET ||
        remote.sin_addr.s_addr != htonl(0xc0a83867) || remote.sin_port != htons(29472)) {
        InterlockedIncrement(&errors);
        return;
    }
    printf("tun_capture=%llu:%u:%.4s\n", (unsigned long long)udp_slots[0].id,
           ntohs(local.sin_port), udp_slots[0].bytes);
    DWORD received = 0;
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), udp_slots[1].bytes, 4, &received, NULL) ||
        received != 4 || WaitForSingleObject(app, 0) != WAIT_TIMEOUT ||
        get_udp_info(udp_slots[0].id, &after) != NF_STATUS_SUCCESS ||
        after.processId != before.processId || after.ip_family != before.ip_family ||
        memcmp(after.localAddress, before.localAddress, sizeof(local)) != 0 ||
        InterlockedCompareExchange(&closed_endpoint, 0, 0) != 0 ||
        udp_receive(udp_slots[0].id, udp_slots[0].remote, udp_slots[1].bytes, 4,
                    (PNF_UDP_OPTIONS)udp_slots[0].options) != NF_STATUS_SUCCESS) {
        InterlockedIncrement(&errors);
        return;
    }
    InterlockedExchange(&udp_slots[1].state, 3);
}
static void NFAPI_CC udp_conn(ENDPOINT_ID id, PNF_UDP_CONN_REQUEST info) { (void)id; (void)info; }

static void udp_post(UdpPost post, LONG *count, ENDPOINT_ID id,
                     const unsigned char *remote, const char *bytes, int length,
                     PNF_UDP_OPTIONS options)
{
    InterlockedIncrement(&active);
    /* 厂商 PassThrough 示例在回调内同步转交原指针。这里不保留任何指针。 */
    if (options != NULL)
        InterlockedExchange(&options_bytes, options->optionsLength);
    if (remote == NULL || length != 4 || bytes == NULL || memcmp(bytes, "echo", 4) != 0) {
        InterlockedIncrement(&errors);
    } else if (defer_udp) {
        const int index = count == &sends ? 0 : 1;
        const size_t header = offsetof(NF_UDP_OPTIONS, options);
        if ((tunnel_udp && index != 0) || options == NULL || options->optionsLength < 0 ||
            (size_t)options->optionsLength > sizeof(udp_slots[index].options) - header ||
            InterlockedCompareExchange(&udp_slots[index].state, 1, 0) != 0) {
            InterlockedIncrement(&errors);
        } else {
            udp_slots[index].id = id;
            /* 目标为 IPv4，固定 ABI 的地址槽仍使用 NF_MAX_ADDRESS_LENGTH。 */
            memcpy(udp_slots[index].remote, remote, sizeof(struct sockaddr_in));
            memcpy(udp_slots[index].bytes, bytes, 4);
            memcpy(udp_slots[index].options, options, header + (size_t)options->optionsLength);
            InterlockedExchange(&udp_slots[index].state, 2);
        }
    } else if (post(id, remote, bytes, length, options) != NF_STATUS_SUCCESS) {
        InterlockedIncrement(&errors);
    }
    InterlockedIncrement(count);
    InterlockedDecrement(&active);
}

static void NFAPI_CC on_udp_send(ENDPOINT_ID id, const unsigned char *remote,
                                const char *bytes, int length, PNF_UDP_OPTIONS options)
{
    udp_post(udp_send, &sends, id, remote, bytes, length, options);
}

static void NFAPI_CC on_udp_receive(ENDPOINT_ID id, const unsigned char *remote,
                                   const char *bytes, int length, PNF_UDP_OPTIONS options)
{
    udp_post(udp_receive, &receives, id, remote, bytes, length, options);
}

static unsigned short packet_checksum(const unsigned char *bytes, int length, unsigned long sum)
{
    for (int offset = 0; offset < length; offset += 2) {
        sum += ((unsigned long)bytes[offset] << 8) |
               (offset + 1 < length ? bytes[offset + 1] : 0);
    }
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (unsigned short)~sum;
}

/* 诊断模式保留原 NFAPI 元数据，只重建 IPv4 和 TCP 校验和。 */
static int normalize_tcp(unsigned char *packet, int length)
{
    const int header = (packet[0] & 15) * 4;
    const int total = (packet[2] << 8) | packet[3];
    if ((packet[0] >> 4) != 4 || packet[9] != IPPROTO_TCP ||
        header < 20 || total != length || header + 20 > length ||
        (packet[6] & 0x3f) != 0 || packet[7] != 0)
        return 0;
    const unsigned long initial = (unsigned short)~packet_checksum(packet + 12, 8, 0) +
                                  6UL + (unsigned long)(length - header);
    if (packet_checksum(packet, header, 0) != 0 ||
        packet_checksum(packet + header, length - header, initial) != 0)
        InterlockedIncrement(&checksum_mismatch);
    packet[10] = packet[11] = 0;
    unsigned short ip = packet_checksum(packet, header, 0);
    packet[10] = (unsigned char)(ip >> 8);
    packet[11] = (unsigned char)ip;
    packet[header + 16] = packet[header + 17] = 0;
    unsigned short tcp = packet_checksum(packet + header, length - header, initial);
    packet[header + 16] = (unsigned char)(tcp >> 8);
    packet[header + 17] = (unsigned char)tcp;
    return 1;
}

static void ip_post(IpPost post, LONG *count, const char *bytes, int length,
                    PNF_IP_PACKET_OPTIONS options)
{
    InterlockedIncrement(&active);
    if (pend_tcp && bytes != NULL && length >= 40) {
        const unsigned char *packet = (const unsigned char *)bytes;
        const int header = (packet[0] & 15) * 4;
        if ((packet[0] >> 4) == 4 && packet[9] == IPPROTO_TCP &&
            header >= 20 && header <= length - 20) {
            if (packet[header + 13] & 1)
                InterlockedIncrement(count == &sends ? &outbound_fin : &inbound_fin);
            if (packet[header + 13] & 4)
                InterlockedIncrement(&tcp_reset);
        }
    }
    if (bytes == NULL || length < 20 || options == NULL)
        InterlockedIncrement(&errors);
    else if (!read_only) {
        unsigned char copy[2048];
        if (normalize_checksums && length <= (int)sizeof(copy)) {
            memcpy(copy, bytes, (size_t)length);
            if (normalize_tcp(copy, length))
                bytes = (const char *)copy;
        }
        if (post(bytes, length, options) != NF_STATUS_SUCCESS)
            InterlockedIncrement(&errors);
    }
    InterlockedIncrement(count);
    if (pend_tcp) {
        LONG *maximum = count == &sends ? &max_tcp_send : &max_tcp_receive;
        LONG previous = InterlockedCompareExchange(maximum, 0, 0);
        while (length > previous) {
            LONG observed = InterlockedCompareExchange(maximum, length, previous);
            if (observed == previous)
                break;
            previous = observed;
        }
    }
    InterlockedDecrement(&active);
}

static void NFAPI_CC on_ip_send(const char *bytes, int length, PNF_IP_PACKET_OPTIONS options)
{
    if (bytes != NULL && length >= 40) {
        const unsigned char *packet = (const unsigned char *)bytes;
        const int offset = (packet[0] & 15) * 4;
        if ((packet[0] >> 4) == 4 && packet[9] == IPPROTO_TCP &&
            offset >= 20 && offset <= length - 20 && (packet[offset + 13] & 0x12) == 2)
            InterlockedIncrement(&initial_syn);
    }
    ip_post(ip_send, &sends, bytes, length, options);
}

static void NFAPI_CC on_ip_receive(const char *bytes, int length, PNF_IP_PACKET_OPTIONS options)
{
    ip_post(ip_receive, &receives, bytes, length, options);
}

static SOCKET bind_local(int tcp, struct sockaddr_in *address)
{
    DWORD timeout = 1500;
    int size = sizeof(*address);
    SOCKET socket_fd = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (socket_fd == INVALID_SOCKET)
        return INVALID_SOCKET;
    if (setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout)) ||
        setsockopt(socket_fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof(timeout)) ||
        bind(socket_fd, (struct sockaddr *)address, size) ||
        getsockname(socket_fd, (struct sockaddr *)address, &size)) {
        closesocket(socket_fd);
        return INVALID_SOCKET;
    }
    return socket_fd;
}

static int echo_once(int tcp, SOCKET peer, SOCKET app, const struct sockaddr_in *destination)
{
    char bytes[4];
    struct sockaddr_in source = {0};
    int size = sizeof(source);
    SOCKET connection = peer;
    int ok = 0;
    if (peer == INVALID_SOCKET) {
        /* 远端只允许使用 SSH 工装启动的隔离 Echo。 */
        if (!tcp)
            return sendto(app, "echo", 4, 0, (const struct sockaddr *)destination,
                          sizeof(*destination)) == 4 &&
                   recv(app, bytes, 4, 0) == 4 && memcmp(bytes, "echo", 4) == 0;
        if (connect(app, (const struct sockaddr *)destination, sizeof(*destination)))
            return 0;
        if (pend_tcp) {
            char sent[4096], received[4096];
            memset(sent, 'T', sizeof(sent));
            int written = 0;
            while (written < (int)sizeof(sent)) {
                const int count = send(app, sent + written, (int)sizeof(sent) - written, 0);
                if (count <= 0)
                    return 0;
                written += count;
            }
            return recv(app, received, (int)sizeof(received), MSG_WAITALL) == (int)sizeof(received) &&
                   memcmp(sent, received, sizeof(sent)) == 0;
        }
        return send(app, "echo", 4, 0) == 4 &&
               recv(app, bytes, 4, tcp ? MSG_WAITALL : 0) == 4 &&
               memcmp(bytes, "echo", 4) == 0;
    }
    if (tcp) {
        if (connect(app, (const struct sockaddr *)destination, sizeof(*destination)))
            return 0;
        connection = accept(peer, NULL, NULL);
        if (connection == INVALID_SOCKET)
            return 0;
        ok = send(app, "echo", 4, 0) == 4 &&
             recv(connection, bytes, 4, MSG_WAITALL) == 4 &&
             memcmp(bytes, "echo", 4) == 0 &&
             send(connection, bytes, 4, 0) == 4 &&
             recv(app, bytes, 4, MSG_WAITALL) == 4;
        closesocket(connection);
    } else {
        ok = sendto(app, "echo", 4, 0, (const struct sockaddr *)destination, sizeof(*destination)) == 4 &&
             recvfrom(peer, bytes, 4, 0, (struct sockaddr *)&source, &size) == 4 &&
             memcmp(bytes, "echo", 4) == 0 &&
             sendto(peer, bytes, 4, 0, (struct sockaddr *)&source, size) == 4 &&
             recv(app, bytes, 4, 0) == 4;
    }
    return ok && memcmp(bytes, "echo", 4) == 0;
}

/* 子进程只生成固定 Host-Only Echo 流量，不加载驱动或 DLL。 */
static int echo_child(int tcp)
{
    WSADATA wsa;
    struct sockaddr_in local = {0}, target = {0};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 2;
    local.sin_family = target.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(0xc0a83801);
    target.sin_addr.s_addr = htonl(0xc0a83867);
    target.sin_port = htons(29472);
    // 动态 TCP 夹具让系统在 connect 时选择源端口。
    SOCKET app = unbound_tcp ? socket(AF_INET, SOCK_STREAM, 0) : bind_local(tcp, &local);
    if (unbound_tcp && app != INVALID_SOCKET) {
        DWORD timeout = 1500;
        if (setsockopt(app, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout)) ||
            setsockopt(app, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof(timeout))) {
            closesocket(app);
            app = INVALID_SOCKET;
        }
    }
    int ok = app != INVALID_SOCKET && echo_once(tcp, INVALID_SOCKET, app, &target);
    if (app != INVALID_SOCKET)
        closesocket(app);
    WSACleanup();
    return ok ? 0 : 1;
}

int wmain(int argc, wchar_t **argv)
{
    WSADATA wsa;
    struct sockaddr_in local = {0}, target = {0}, control = {0};
    static NF_EventHandler handler;
    static NF_IPEventHandler ip_handler = {on_ip_receive, on_ip_send};
    NF_RULE rule = {0};
    SOCKET peer = INVALID_SOCKET, app = INVALID_SOCKET, other = INVALID_SOCKET;
    PROCESS_INFORMATION child = {0};
    STARTUPINFOW startup = {0};
    int result = 1, initialized = 0, echo_ok = 0, control_ok = 0, rule_status = -99;
    HMODULE library;
    if (argc == 2 && wcscmp(argv[1], L"--echo-udp") == 0)
        return echo_child(0);
    if (argc == 2 && wcscmp(argv[1], L"--echo-tcp") == 0)
        return echo_child(1);
    if (argc == 2 && (wcscmp(argv[1], L"--echo-tcp-large") == 0 ||
                      wcscmp(argv[1], L"--echo-tcp-unbound") == 0)) {
        pend_tcp = 1;
        unbound_tcp = wcscmp(argv[1], L"--echo-tcp-unbound") == 0;
        return echo_child(1);
    }
    if (argc != 4 && argc != 5)
        return 2;
    const int udp_child_out = wcscmp(argv[2], L"udp-child-out") == 0;
    tunnel_udp = wcscmp(argv[2], L"udp-child-tunnel") == 0;
    reuse_udp_post = wcscmp(argv[2], L"udp-child-reuse") == 0;
    defer_udp = tunnel_udp || reuse_udp_post || wcscmp(argv[2], L"udp-child-deferred") == 0;
    const int udp_child = udp_child_out || defer_udp || wcscmp(argv[2], L"udp-child") == 0;
    normalize_checksums = wcscmp(argv[2], L"tcp-pend-post-checksum") == 0;
    reject_rule_install = wcscmp(argv[2], L"tcp-pend-rule-failure") == 0;
    block_tcp = reject_rule_install || wcscmp(argv[2], L"tcp-pend-block") == 0;
    const int post_tcp = block_tcp || normalize_checksums || wcscmp(argv[2], L"tcp-pend-post") == 0;
    unbound_tcp = post_tcp || wcscmp(argv[2], L"tcp-pend-unbound") == 0;
    pend_tcp = unbound_tcp || wcscmp(argv[2], L"tcp-pend-child") == 0;
    const int tcp_child = pend_tcp || wcscmp(argv[2], L"tcp-connect-child") == 0;
    const int separate = udp_child || tcp_child;
    const int tcp = !udp_child && wcscmp(argv[2], L"udp") != 0;
    const int connect_only = tcp_child || wcscmp(argv[2], L"tcp-connect") == 0;
    if (separate && argc != 5)
        return 2;
    read_only = (pend_tcp && !post_tcp) || wcscmp(argv[2], L"tcp-readonly") == 0;
    if (tcp && !read_only && !connect_only && wcscmp(argv[2], L"tcp") != 0)
        return 2;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 2;
    local.sin_family = AF_INET;
    if (InetPtonW(AF_INET, argv[3], &local.sin_addr) != 1)
        return 2;
    target = control = local;
    if (argc == 5) {
        if (wcscmp(argv[3], L"192.168.56.1") ||
            wcscmp(argv[4], L"192.168.56.103"))
            return 2;
        if (InetPtonW(AF_INET, argv[4], &target.sin_addr) != 1)
            return 2;
        target.sin_port = htons(29472);
    }
    library = LoadLibraryExW(argv[1], NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (library == NULL)
        return 2;
    /* 导出类型取自固定头文件。夹具持有 DLL 引用直到进程退出。 */
#define LOAD(variable, symbol, type) type variable = (type)GetProcAddress(library, #symbol)
    typedef NF_STATUS (NFAPI_CC *Init)(const char *, NF_EventHandler *);
    typedef void (NFAPI_CC *Free)(void);
    typedef void (NFAPI_CC *SetOptions)(DWORD, DWORD);
    typedef NF_STATUS (NFAPI_CC *Add)(PNF_RULE, int);
    typedef NF_STATUS (NFAPI_CC *Complete)(ENDPOINT_ID, PNF_TCP_CONN_INFO);
    typedef NF_STATUS (NFAPI_CC *Delete)(void);
    typedef void (NFAPI_CC *SetIp)(NF_IPEventHandler *);
    LOAD(init, nf_init, Init);
    LOAD(free_session, nf_free, Free);
    LOAD(set_options, nf_setOptions, SetOptions);
    LOAD(add_rule, nf_addRule, Add);
    LOAD(complete, nf_completeTCPConnectRequest, Complete);
    LOAD(delete_rules, nf_deleteRules, Delete);
    LOAD(set_ip, nf_setIPEventHandler, SetIp);
    typedef NF_STATUS (NFAPI_CC *GetUdpInfo)(ENDPOINT_ID, PNF_UDP_CONN_INFO);
    get_udp_info = (GetUdpInfo)GetProcAddress(library, "nf_getUDPConnInfo");
    udp_send = (UdpPost)GetProcAddress(library, "nf_udpPostSend");
    udp_receive = (UdpPost)GetProcAddress(library, "nf_udpPostReceive");
    ip_send = (IpPost)GetProcAddress(library, "nf_ipPostSend");
    ip_receive = (IpPost)GetProcAddress(library, "nf_ipPostReceive");
    if (!init || !free_session || !set_options || !add_rule || !delete_rules || !set_ip ||
        !udp_send || !udp_receive || !ip_send || !ip_receive || (tunnel_udp && !get_udp_info) ||
        (pend_tcp && !complete))
        return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    handler.threadStart = thread_start;
    handler.threadEnd = thread_end;
    handler.tcpConnectRequest = tcp_conn;
    handler.tcpConnected = tcp_notice;
    handler.tcpClosed = pend_tcp ? tcp_closed_notice : tcp_notice;
    handler.tcpReceive = tcp_buffer;
    handler.tcpSend = tcp_buffer;
    handler.tcpCanReceive = ready;
    handler.tcpCanSend = ready;
    handler.udpCreated = udp_notice;
    handler.udpConnectRequest = udp_conn;
    handler.udpClosed = udp_closed;
    handler.udpSend = on_udp_send;
    handler.udpReceive = on_udp_receive;
    handler.udpCanReceive = ready;
    handler.udpCanSend = ready;
    set_options(1, NFF_DONT_DISABLE_TEREDO | NFF_DONT_DISABLE_TCP_OFFLOADING |
                   NFF_DISABLE_AUTO_REGISTER | NFF_DISABLE_AUTO_START);
    int init_status = init("netfilter2", &handler);
    printf("nf_init=%d\n", init_status);
    if (init_status != NF_STATUS_SUCCESS)
        goto done;
    initialized = 1;
    if (tcp)
        set_ip(&ip_handler);
    if (argc == 4)
        peer = bind_local(tcp, &target);
    app = bind_local(tcp, &local);
    other = bind_local(tcp, &control);
    if (app == INVALID_SOCKET || other == INVALID_SOCKET ||
        (argc == 4 && (peer == INVALID_SOCKET || (tcp && listen(peer, 2) != 0))))
        goto done;
    if (separate) {
        wchar_t executable[MAX_PATH];
        wchar_t udp_command[] = L"probe --echo-udp";
        wchar_t tcp_command[] = L"probe --echo-tcp";
        wchar_t large_command[] = L"probe --echo-tcp-large";
        wchar_t unbound_command[] = L"probe --echo-tcp-unbound";
        wchar_t *command = tcp ? tcp_command : udp_command;
        if (pend_tcp)
            command = unbound_tcp ? unbound_command : large_command;
        DWORD path_length = GetModuleFileNameW(NULL, executable, MAX_PATH);
        startup.cb = sizeof(startup);
        if (path_length == 0 || path_length >= MAX_PATH ||
            !CreateProcessW(executable, command, NULL, NULL,
                            FALSE, CREATE_SUSPENDED, NULL, NULL, &startup, &child))
            goto done;
    }
    rule.protocol = tcp ? IPPROTO_TCP : IPPROTO_UDP;
    rule.processId = separate ? child.dwProcessId : GetCurrentProcessId();
    target_pid = rule.processId;
    scoped_tcp_target = target;
    scoped_tcp_source = local.sin_addr;
    /* SDK2 的 UDP 数据规则保留方向字段为零。 */
    rule.direction = tcp ? NF_D_BOTH : (separate && !udp_child_out ? 0 : NF_D_OUT);
    rule.ip_family = AF_INET;
    rule.localPort = local.sin_port;
    rule.remotePort = target.sin_port;
    memcpy(rule.localIpAddress, &local.sin_addr, 4);
    memcpy(rule.remoteIpAddress, &target.sin_addr, 4);
    memset(rule.localIpAddressMask, 255, 4);
    memset(rule.remoteIpAddressMask, 255, 4);
    rule.filteringFlag = tcp ? NF_FILTER_AS_IP_PACKETS : NF_FILTER;
    if (read_only)
        rule.filteringFlag |= NF_READONLY;
    if (connect_only) {
        rule.direction = NF_D_OUT;
        rule.filteringFlag = NF_INDICATE_CONNECT_REQUESTS;
    }
    if (!tcp || separate) {
        /* 在目标 endpoint 创建前安装。PID 和远端地址端口限制代理规则。 */
        closesocket(app);
        app = INVALID_SOCKET;
        rule.localPort = 0;
        memset(rule.localIpAddress, 0, sizeof(rule.localIpAddress));
        memset(rule.localIpAddressMask, 0, sizeof(rule.localIpAddressMask));
    }
    rule_status = add_rule(&rule, 1);
    if (rule_status != NF_STATUS_SUCCESS)
        goto done;
    if (!tcp && !separate) {
        /* 负对照 socket 有独立的本地端口，表头明确放行。 */
        rule.localPort = control.sin_port;
        rule.filteringFlag = NF_ALLOW;
        rule_status = add_rule(&rule, 1);
        if (rule_status != NF_STATUS_SUCCESS)
            goto done;
        app = bind_local(tcp, &local);
        if (app == INVALID_SOCKET)
            goto done;
    }
    control_ok = echo_once(tcp, peer, other, &target);
    const LONG control_callbacks = InterlockedCompareExchange(&sends, 0, 0) +
                                   InterlockedCompareExchange(&receives, 0, 0);
    const LONG control_connect = InterlockedCompareExchange(&connect_pid, 0, 0);
    if (separate) {
        DWORD child_exit = 1;
        if (ResumeThread(child.hThread) != (DWORD)-1) {
            DWORD wait;
            if (pend_tcp) {
                const ULONGLONG deadline = GetTickCount64() + 4000;
                do {
                    if (InterlockedCompareExchange(&pending_state, 3, 2) == 2) {
                        NF_RULE exact = rule;
                        struct sockaddr_in assigned;
                        memcpy(&assigned, pending_info.localAddress, sizeof(assigned));
                        /* 仅为固定 Host-Only 路径补全内核尚未填入的本地地址。 */
                        if (assigned.sin_addr.s_addr == 0)
                            assigned.sin_addr = scoped_tcp_source;
                        exact.localPort = assigned.sin_port;
                        memcpy(exact.localIpAddress, &assigned.sin_addr, 4);
                        memset(exact.localIpAddressMask, 255, 4);
                        exact.processId = 0;
                        exact.direction = NF_D_BOTH;
                        exact.filteringFlag = NF_FILTER_AS_IP_PACKETS;
                        if (read_only)
                            exact.filteringFlag |= NF_READONLY;
                        const int installed = reject_rule_install ? NF_STATUS_FAIL :
                            block_tcp ? NF_STATUS_SUCCESS : add_rule(&exact, 1);
                        pending_info.filteringFlag = !block_tcp && installed == NF_STATUS_SUCCESS ? NF_ALLOW : NF_BLOCK;
                        const int completed = complete(pending_id, &pending_info);
                        printf("dynamic_rule=%d complete_request=%d\n", installed, completed);
                        if ((installed != NF_STATUS_SUCCESS && !reject_rule_install) ||
                            completed != NF_STATUS_SUCCESS)
                            InterlockedIncrement(&errors);
                    }
                    wait = WaitForSingleObject(child.hProcess, 5);
                } while (wait == WAIT_TIMEOUT && GetTickCount64() < deadline);
            } else if (defer_udp) {
                const ULONGLONG deadline = GetTickCount64() + 4000;
                do {
                    /* 活动计数归零后才提交副本。热路径以外轮询有截止时间。 */
                    if (InterlockedCompareExchange(&active, 0, 0) == 0) {
                        if (tunnel_udp)
                            pump_tunnel_post(child.hProcess, child.dwProcessId);
                        else
                            pump_udp_posts();
                    }
                    wait = WaitForSingleObject(child.hProcess, 5);
                } while (wait == WAIT_TIMEOUT && GetTickCount64() < deadline);
            } else {
                wait = WaitForSingleObject(child.hProcess, 4000);
            }
            if (wait == WAIT_OBJECT_0 && GetExitCodeProcess(child.hProcess, &child_exit))
                echo_ok = child_exit == 0;
        }
    } else {
        echo_ok = echo_once(tcp, peer, app, &target);
    }
    printf("pid=%lu direction=%u probe_local_port=%u target_port=%u control_echo=%d control_callbacks=%ld control_connect_pid=%ld target_echo=%d\n",
           rule.processId, rule.direction, ntohs(local.sin_port), ntohs(target.sin_port),
           control_ok, control_callbacks, control_connect, echo_ok);
    if (control_ok && control_callbacks == 0 && control_connect == 0 &&
        (block_tcp ? !echo_ok : echo_ok))
        result = 0;
done:
    if (child.hProcess != NULL) {
        if (WaitForSingleObject(child.hProcess, 0) != WAIT_OBJECT_0) {
            if (!TerminateProcess(child.hProcess, 1) ||
                WaitForSingleObject(child.hProcess, 2000) != WAIT_OBJECT_0)
                InterlockedIncrement(&errors);
        }
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
    if (initialized) {
        const int delete_status = delete_rules();
        free_session();
        if (delete_status != NF_STATUS_SUCCESS)
            result = 1;
        printf("nf_deleteRules=%d nf_free_returned=1\n", delete_status);
    }
    printf("rule=%d send_callbacks=%ld receive_callbacks=%ld post_errors=%ld options_length=%ld active_after_free=%ld workers_after_free=%ld initial_syn=%ld connect_pid=%ld connect_port=%ld\n",
           rule_status, sends, receives, errors, options_bytes, active, threads,
           initial_syn, connect_pid, connect_local_port);
    if (connect_only) {
        if (connect_pid != (LONG)rule.processId || connect_local_port == 0 ||
            (!separate && connect_local_port != ntohs(local.sin_port)))
            result = 1;
        if (pend_tcp) {
            printf("pending_state=%ld tcp_closed=%ld max_send_ipv4=%ld max_receive_ipv4=%ld local_unspecified=%ld\n",
                   pending_state, tcp_closed_count, max_tcp_send, max_tcp_receive,
                   connect_local_unspecified);
            printf("outbound_fin=%ld inbound_fin=%ld tcp_reset=%ld checksum_mismatch=%ld\n",
                   outbound_fin, inbound_fin, tcp_reset, checksum_mismatch);
            if (pending_state != 3 ||
                (block_tcp ? (initial_syn != 0 || sends != 0 || receives != 0) :
                             (initial_syn == 0 || receives == 0)))
                result = 1;
        }
    } else if (tunnel_udp ? (sends != 1 || receives != 0) : (sends == 0 || receives == 0)) {
        result = 1;
    }
    if (errors != 0 || active != 0 || threads != 0)
        result = 1;
    if (defer_udp) {
        printf("deferred_send_state=%ld deferred_receive_state=%ld\n", udp_slots[0].state, udp_slots[1].state);
        if (udp_slots[0].state != 3 || udp_slots[1].state != 3)
            result = 1;
    }
    if (reuse_udp_post)
        printf("udp_target_closed=%ld\n", closed_endpoint);
    if (other != INVALID_SOCKET) closesocket(other);
    if (app != INVALID_SOCKET) closesocket(app);
    if (peer != INVALID_SOCKET) closesocket(peer);
    WSACleanup();
    return result;
}
